# Changelog

## v0.6.0 — Security & Stability

### Security and reliability
- Limit named pipe instances to 32 and accept one bounded newline-delimited request per connection.
- Bound request reception and response transmission to five seconds each; existing authorization checks remain in place.
- Restart the dashboard and tray after a successful elevated service restart.
- Track threat intelligence sources individually, retry failed sources independently, and allow more time for URLhaus downloads.
- Show partial feed failures without implying that local protection has stopped.

- Persist protection state and absolute pause deadlines across service restarts; emergency disable takes precedence.

### Validation
- Windows CI and Dev Build passed for `fb5e159`; six functional Windows checks were reported successful.
- Windows CI and Dev Build passed for `e55419e`. Dedicated IPC saturation and real Windows registry persistence tests remain pending.
- Sustained reconnect flooding and long-running RPC handlers are not fully mitigated by transport deadlines.


