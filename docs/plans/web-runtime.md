# Named sign-in (removed)

Named sign-in was a planned username and password browser mode over HTTPS. It
was never switched on in any release, and its code and tests have been removed.
The design records are in Git history.

`oc-box web` opens the [live 3-pane Studio](../web-studio.md) with a one-use
localhost link, described in the
[CLI reference](../cli.md#web--studio-browser-interface).

## Decision

Username and password sign-in is out of the combined release scope. Keep named
sign-in disabled and preserve prior evidence. Do not integrate the earlier
"Phase 2" sign-in feature branch or use it as an activation gate.
