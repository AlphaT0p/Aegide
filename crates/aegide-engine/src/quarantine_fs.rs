//! Handle-relative filesystem operations for the privileged quarantine service.

use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr::{null, null_mut};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DELETE_ON_CLOSE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
    FILE_OPEN_IF, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, FileRenameInformation,
    NtCreateFile, NtSetInformationFile,
};
use windows_sys::Win32::Foundation::{
    NTSTATUS, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, RtlNtStatusToDosError, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_NORMAL, FILE_DISPOSITION_FLAG_ON_CLOSE,
    FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES,
    FILE_RENAME_INFO, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, FileDispositionInfo,
    FileDispositionInfoEx, GetFileInformationByHandle, GetFinalPathNameByHandleW, SYNCHRONIZE,
    SetFileInformationByHandle,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn check_status(status: NTSTATUS) -> io::Result<()> {
    if status >= 0 {
        return Ok(());
    }
    // SAFETY: converts an NTSTATUS value and does not dereference any pointers.
    Err(io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32))
}

fn name_units(name: &OsStr) -> io::Result<Vec<u16>> {
    let units: Vec<_> = name.encode_wide().collect();
    if units.is_empty()
        || units.len() > 255
        || units.iter().any(|&c| c < 32 || [34, 42, 47, 58, 60, 62, 63, 92, 124].contains(&c))
        || matches!(units.last(), Some(32 | 46))
    {
        return Err(invalid("nom de fichier interdit en quarantaine"));
    }
    Ok(units)
}

fn open_child(
    parent: &File,
    name: &OsStr,
    access: u32,
    share: u32,
    disposition: u32,
    options: u32,
) -> io::Result<File> {
    let mut name = name_units(name)?;
    let length = (name.len() * size_of::<u16>()) as u16;
    let name = UNICODE_STRING { Length: length, MaximumLength: length, Buffer: name.as_mut_ptr() };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.as_raw_handle(),
        ObjectName: &name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: null(),
        SecurityQualityOfService: null(),
    };
    let mut handle = null_mut();
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: the name, parent handle, and output buffers remain live for the
    // synchronous call. On success the returned handle is owned by this function.
    check_status(unsafe {
        NtCreateFile(
            &mut handle,
            access | SYNCHRONIZE,
            &attributes,
            &mut status,
            null(),
            FILE_ATTRIBUTE_NORMAL,
            share,
            disposition,
            options | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            null(),
            0,
        )
    })?;
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// Keep every ancestor open without delete sharing. Each next component is
/// opened relative to its verified parent, never via another full-path lookup.
pub(crate) struct Directory {
    leaf: File,
    _ancestors: Vec<File>,
}

impl Directory {
    pub(crate) fn open(path: &Path, create: bool) -> io::Result<Self> {
        let absolute = std::path::absolute(path)?;
        let mut components = absolute.components();
        let Some(Component::Prefix(prefix)) = components.next() else {
            return Err(invalid("lecteur Windows requis"));
        };
        let (Prefix::Disk(_) | Prefix::VerbatimDisk(_)) = prefix.kind() else {
            return Err(invalid("chemin hors lecteur Windows"));
        };
        if components.next() != Some(Component::RootDir) {
            return Err(invalid("chemin absolu requis"));
        }
        let mut root = PathBuf::from(prefix.as_os_str());
        root.push(r"\");
        let mut leaf = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES | FILE_TRAVERSE)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&root)
            .map_err(|e| io::Error::other(format!("ouverture de {root:?} : {e}")))?;
        let mut ancestors = Vec::new();
        for component in components {
            let Component::Normal(name) = component else {
                return Err(invalid("composant de chemin interdit"));
            };
            if leaf.metadata()?.file_attributes() & crate::scan::SKIP_ATTRS != 0 {
                return Err(invalid("répertoire redirigé ou hors ligne"));
            }
            let open = |disposition| {
                open_child(
                    &leaf,
                    name,
                    FILE_READ_ATTRIBUTES | FILE_TRAVERSE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    disposition,
                    FILE_DIRECTORY_FILE,
                )
            };
            let next = match open(FILE_OPEN) {
                Err(error) if create && error.kind() == io::ErrorKind::NotFound => open(FILE_OPEN_IF),
                result => result,
            }.map_err(|e| io::Error::other(format!("ouverture de {name:?} : {e}")))?;
            ancestors.push(leaf);
            leaf = next;
        }
        if leaf.metadata()?.file_attributes() & crate::scan::SKIP_ATTRS != 0 {
            return Err(invalid("répertoire redirigé ou hors ligne"));
        }
        Ok(Self { leaf, _ancestors: ancestors })
    }

    pub(crate) fn parent(path: &Path, create: bool) -> io::Result<(Self, OsString)> {
        let path = std::path::absolute(path)?;
        let name = path.file_name().ok_or_else(|| invalid("nom de fichier requis"))?;
        name_units(name)?;
        let parent = path.parent().ok_or_else(|| invalid("répertoire parent requis"))?;
        Ok((Self::open(parent, create)?, name.to_os_string()))
    }

    pub(crate) fn read(&self, name: &OsStr, removable: bool) -> io::Result<File> {
        let access = FILE_GENERIC_READ | if removable { DELETE } else { 0 };
        let file = open_child(&self.leaf, name, access, FILE_SHARE_READ, FILE_OPEN, FILE_NON_DIRECTORY_FILE)?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: file is live and info points to a writable Windows structure.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if info.dwFileAttributes & crate::scan::SKIP_ATTRS != 0 || info.nNumberOfLinks != 1 {
            return Err(invalid("fichier redirigé, hors ligne ou lié"));
        }
        Ok(file)
    }

    pub(crate) fn create(&self, name: &OsStr, temporary: bool) -> io::Result<File> {
        let options = FILE_NON_DIRECTORY_FILE | if temporary { FILE_DELETE_ON_CLOSE } else { 0 };
        open_child(&self.leaf, name, FILE_GENERIC_WRITE | DELETE, 0, FILE_CREATE, options)
    }

    pub(crate) fn lock(&self, name: &OsStr) -> io::Result<File> {
        open_child(
            &self.leaf,
            name,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            0,
            FILE_OPEN_IF,
            FILE_NON_DIRECTORY_FILE,
        )
    }
}

/// Atomically publishes a temporary file under a new name in its own directory.
pub(crate) fn publish(file: &File, name: &OsStr) -> io::Result<()> {
    let name = name_units(name)?;
    let offset = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let name_bytes = name.len() * size_of::<u16>();
    let size = (offset + name_bytes).max(size_of::<FILE_RENAME_INFO>());
    let mut storage = vec![0usize; size.div_ceil(size_of::<usize>())];
    let info = storage.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: storage is aligned and large enough for the header and UTF-16
    // name. The zeroed flags prohibit replacing an existing destination.
    check_status(unsafe {
        // A simple name with a null root renames within the file's own directory.
        (*info).FileNameLength = name_bytes as u32;
        (&raw mut (*info).FileName).cast::<u16>().copy_from_nonoverlapping(name.as_ptr(), name.len());
        NtSetInformationFile(file.as_raw_handle(), &mut status, info.cast(), size as u32, FileRenameInformation)
    })?;
    let disposition = FILE_DISPOSITION_INFO_EX { Flags: FILE_DISPOSITION_FLAG_ON_CLOSE };
    // SAFETY: the live file handle and disposition structure match the information class.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfoEx,
            (&raw const disposition).cast(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    };
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

pub(crate) fn remove(file: &File) -> io::Result<()> {
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    // SAFETY: the live file handle and disposition structure match the information class.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&raw const disposition).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

pub(crate) fn resolved_path(file: &File) -> io::Result<PathBuf> {
    let mut buffer = vec![0u16; 32_768];
    // SAFETY: file is live and buffer can hold the stated number of UTF-16 units.
    let length = unsafe {
        GetFinalPathNameByHandleW(file.as_raw_handle(), buffer.as_mut_ptr(), buffer.len() as u32, 0)
    } as usize;
    if length == 0 {
        return Err(io::Error::last_os_error());
    }
    if length >= buffer.len() {
        return Err(invalid("chemin résolu trop long"));
    }
    let dos_prefix = [92, 92, 63, 92];
    let name = buffer[..length].strip_prefix(&dos_prefix).ok_or_else(|| invalid("lecteur Windows requis"))?;
    let path = PathBuf::from(OsString::from_wide(name));
    if !matches!(path.components().next(), Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_))) {
        return Err(invalid("chemin hors lecteur Windows"));
    }
    Ok(path)
}
