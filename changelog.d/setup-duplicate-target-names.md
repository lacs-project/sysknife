Fixed

- **`sysknife-setup` keeps every named VM target in `.mcp.json`.** ({pr}) Three
  or more targets given the same name collapsed onto one server key, so a later
  target silently replaced an earlier one; each duplicate now keeps its own
  `-2`, `-3`, ... suffix.
