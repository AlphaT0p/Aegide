# Changelog

## Unreleased — planned v0.5.2

### Security and reliability
- Limit named pipe instances to 32 and accept one bounded newline-delimited request per connection.
- Bound request reception and response transmission to five seconds each; existing authorization checks remain in place.
- Restart the dashboard and tray after a successful elevated service restart.
- Track threat intelligence sources individually, retry failed sources independently, and allow more time for URLhaus downloads.
- Show partial feed failures without implying that local protection has stopped.

### Validation
- Windows CI and Dev Build passed for `fb5e159`; six functional Windows checks were reported successful.
- Dedicated IPC saturation and timeout tests, protection-state persistence and UAC cancellation validation remain pending.
- Sustained reconnect flooding and long-running RPC handlers are not fully mitigated by transport deadlines.

No stable release is approved by this document alone.
