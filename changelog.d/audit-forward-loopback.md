Security

- **The daemon refuses a remote audit syslog sink.** ({pr}) Audit forwarding
  sent action names, summaries, approval ids and caller identities as clear-text
  UDP to any address. The daemon now starts only when
  `[audit.forward.syslog] host` is a loopback address (`127.0.0.0/8` or
  `[::1]`). This breaks existing remote sinks: before upgrading, run a relay
  such as rsyslog on the same host, have it listen on `127.0.0.1:514` and
  forward over TLS, and set `host = "127.0.0.1:514"`.
  `docs/configuration.md` has the rsyslog drop-in. Closes
  [#728](https://github.com/lacs-project/sysknife/issues/728).
