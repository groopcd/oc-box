"""Help views for the launcher without changing its shared argument grammar."""

import argparse
import sys


class _ImplicitCommand(str):
    """Keep the original default valid while distinguishing it from argv."""


DEFAULT_COMMAND = _ImplicitCommand("start")


_COMMAND_GROUPS = (
    (
        "Workspaces",
        (
            (
                "create",
                "Create a new workspace (optionally standalone) and launch OpenCode",
            ),
            ("start", "Start or resume OpenCode (default)"),
            ("stop", "Stop a workspace container without removing it"),
            ("sync", "Archive workspace conversations to the host"),
            ("reset", "Plan or change an existing workspace; rebuild explicitly"),
            ("repair", "Repair the registered project directory identity"),
            ("purge", "Remove workspace resources"),
            (
                "preferences",
                "View or save file-open, import, preview, and sync preferences",
            ),
        ),
    ),
    (
        "Interfaces and sharing",
        (
            ("terminal", "Open a session terminal or a maintenance shell"),
            ("web", "Open Studio with the native OpenCode browser interface"),
            ("tui", "Open the experimental workspace manager"),
            ("share", "Share a host file or directory read-only with a live workspace"),
            ("attach", "Attach a host image to a native OpenCode session"),
            ("factory", "Run opt-in Factory agents"),
        ),
    ),
    (
        "Inspection and diagnostics",
        (
            ("list", "List registered workspaces"),
            ("status", "Report workspace resources and sessions"),
            ("logs", "Read launcher activity or follow environment preparation"),
            ("distros", "List supported container distributions"),
            ("doctor", "Check prerequisites and show installation guidance"),
            ("runtime-check", "Check an exact OpenCode 2.x release in isolation"),
        ),
    ),
    (
        "Credentials and backups",
        (
            ("credentials", "View or set workspace credential forwarding"),
            ("secrets", "Manage the encrypted host vault"),
            ("backup", "Create an encrypted workspace backup"),
            ("backup-info", "Inspect an encrypted workspace backup"),
            ("restore", "Restore a backup into a new workspace"),
        ),
    ),
    (
        "Installation",
        (
            ("upgrade", "Check for or install a launcher update"),
            ("--uninstall", "Review or remove the verified launcher installation"),
            ("completion", "Print the Bash completion script"),
            ("addon", "Read or save a workspace add-on switch"),
        ),
    ),
)

# Keys select existing actions by dest or option string. Shared destinations
# include every spelling with that destination (for example, both log toggles).
_RESOURCE_KEYS = ("cpus", "memory", "pids_limit")
_OPTION_GROUPS = {
    "workspace": ("Workspace selection", ("project", "workspace")),
    "create-project": ("Project selection", ("project",)),
    "standalone": (
        "Workspace creation and standalone isolation",
        (
            "standalone",
            "opencode_version",
            "--verify-runtime",
            "seed_config",
            "no_start",
        ),
    ),
    "session": ("Session and model", ("new", "resume", "import_session", "model")),
    "create-session": ("Initial session and model", ("new", "model")),
    "container": (
        "Container setup and resources",
        (
            "distro",
            *_RESOURCE_KEYS,
            "device",
            "podman_arg",
            "clear_devices",
            "clear_podman_args",
        ),
    ),
    "create-container": (
        "Container setup and resources",
        ("distro", *_RESOURCE_KEYS, "device", "podman_arg"),
    ),
    "sync-resources": ("Container resource limits", _RESOURCE_KEYS),
    "reset-options": (
        "Preview or explicitly rebuild",
        ("reset_plan", "reset_recreate"),
    ),
    "reset-limits": ("Fixed limits (stopped, no rebuild)", (*_RESOURCE_KEYS, "swap")),
    "reset-standalone": (
        "Standalone runtime (stopped, no rebuild)",
        ("opencode_version", "verify_runtime"),
    ),
    "reset-creation": (
        "Creation settings (changes require --recreate)",
        ("distro", "device", "podman_arg", "clear_devices", "clear_podman_args"),
    ),
    "reset-preferences": (
        "Future-client preferences (no rebuild)",
        ("host_drop", "host_clipboard", "host_clipboard_symlinks"),
    ),
    "reset-client": (
        "Native client and launch choices (no rebuild)",
        (
            "new",
            "resume",
            "model",
            "image_preview",
            "host_file_open",
            "no_vault",
            "live_history_sync",
            "live_history_sync_sidebar",
            "features_sidebar",
        ),
    ),
    "auto-limits": (
        "Optional automatic resource ceilings",
        ("auto_pids_max", "auto_cpus_max", "auto_memory_max", "auto_swap_max"),
    ),
    "sync-mode": ("History and guided repair", ("persisted", "repair_interrupted")),
    "native": (
        "Native terminal UI",
        (
            "image_preview",
            "host_file_open",
            "host_drop",
            "host_clipboard",
            "host_clipboard_symlinks",
            "features_sidebar",
        ),
    ),
    "vault": ("Credential delivery", ("no_vault",)),
    "factory-start": ("Factory orchestration", ("factory",)),
    "history": (
        "History synchronization",
        ("live_history_sync", "live_history_sync_sidebar"),
    ),
    "runtime-guard": (
        "Native runtime safeguard",
        (
            "runtime_guard",
            "runtime_slots",
            "convert_legacy_container",
            "rebuild_legacy_container",
        ),
    ),
    "logging": (
        "Lifecycle logging",
        ("log_dir", "journald", "lifecycle_diagnostics", "verbose"),
    ),
    "preparation": ("Preparation diagnostics", ("capture_preparation",)),
    "terminal": ("Terminal mode", ("terminal_session", "maintenance")),
    "private-home": ("Private home", ("repair_private_home",)),
    "status": ("Output", ("json", "table")),
    "purge": (
        "Removal options",
        (
            "delete_sessions",
            "all",
            "yes",
            "discard_unsynced",
            "discard_factory_results",
            "discard_guarded",
            "cleanup",
        ),
    ),
    "credentials": (
        "Credential policy",
        ("credential_mode", "env_secret", "vault_secret", "clear_credentials"),
    ),
    "release": (
        "Release selection",
        (
            "check",
            "upgrade_force",
            "upgrade_rollback",
            "upgrade_prune",
            "update_channel",
            "upgrade_vault",
            "upgrade_without_vault",
            "upgrade_tui",
            "upgrade_without_tui",
            "upgrade_studio",
            "upgrade_without_studio",
        ),
    ),
    "auto-update": ("Automatic updates", ("auto_update",)),
    "help": ("Help", ("-h",)),
}

_LAUNCH_GROUPS = (
    "workspace",
    "session",
    "container",
    "native",
    "vault",
    "history",
    "logging",
    "preparation",
)
_COMMAND_SCOPES = {
    "create": (
        "create-project",
        "standalone",
        "create-session",
        "create-container",
        "native",
        "vault",
        "history",
        "logging",
        "preparation",
    ),
    "start": (*_LAUNCH_GROUPS, "runtime-guard", "factory-start"),
    "reset": (
        "workspace",
        "reset-options",
        "reset-limits",
        "auto-limits",
        "reset-standalone",
        "reset-creation",
        "reset-preferences",
        "reset-client",
        "logging",
        "preparation",
    ),
    "stop": ("workspace", "logging"),
    "sync": ("workspace", "sync-mode", "sync-resources", "logging", "preparation"),
    "terminal": ("workspace", "terminal", "logging"),
    "repair": ("workspace", "private-home"),
    "purge": ("workspace", "purge"),
    "credentials": ("workspace", "credentials"),
    "upgrade": ("release", "auto-update"),
    "status": ("workspace", "status"),
    "list": (),
    "distros": (),
}
_WORKSPACE_NOTE = "With no workspace selector, use the current directory."
_LOGGING_NOTE = "Logging options apply to this invocation only."
_LAUNCH_REQUIREMENTS = "Run on the Linux host as a regular user with rootless Podman and native OpenCode installed."
_COMMAND_NOTES = {
    "create": (
        "Create a new workspace for an unregistered project directory; refuses an existing workspace.",
        "With no --project selector, use the current directory.",
        "Pass --standalone to keep OpenCode, configuration, auth, credentials (mode 'none'), and history strictly inside the container without requiring host OpenCode.",
        "With --standalone, --opencode-version pins a canonical 1.x or 2.x release (default: latest stable 2.x from npm) and --seed-config makes a one-time initial copy of host ~/.config/opencode.",
        "Pass --no-start to initialize the workspace and container without launching OpenCode.",
        _LOGGING_NOTE,
    ),
    "start": (
        "This is the default command.",
        _LAUNCH_REQUIREMENTS,
        _WORKSPACE_NOTE,
        "Use 'oc-box reset' to change settings for an existing container.",
        _LOGGING_NOTE,
    ),
    "reset": (
        _WORKSPACE_NOTE,
        "Without change options, reset still rebuilds and launches. Changed distro, device or Podman options require --recreate.",
        "Rebuilding keeps the project, private home and sessions. Exit the owning client first; packages installed in the old OS are lost.",
        "Fixed resource changes by themselves require a stopped container and a verified in-place update. They do not launch OpenCode.",
        "For a standalone workspace, --opencode-version updates the pinned OpenCode release on a stopped container without rebuilding the OS.",
        "Save automatic ceilings separately. Standalone host drop and clipboard options save future-client preferences without launching.",
        "Session, model, vault, live history sync, host file-open and image-preview options use the existing container unless you ask to rebuild.",
        _LOGGING_NOTE,
    ),
    "stop": (_WORKSPACE_NOTE, _LOGGING_NOTE),
    "sync": (
        _WORKSPACE_NOTE,
        "Exports workspace conversations to the host and stops the container afterward; it may prepare or recreate the environment.",
        "Use --persisted for a guarded snapshot without normal preparation or container recreation.",
        (
            "Set resource limits only when recreating a missing container for a "
            "registered workspace; use reset for an existing container."
        ),
        _LOGGING_NOTE,
    ),
    "terminal": (
        _WORKSPACE_NOTE,
        "Requires an interactive host terminal. The V2 session shell needs an existing private owner; OpenCode 1.x only supports the maintenance shell.",
        _LOGGING_NOTE,
    ),
    "repair": (
        _WORKSPACE_NOTE,
        "Repair the original registered directory and its marker; never overwrite another workspace's marker.",
    ),
    "purge": (
        _WORKSPACE_NOTE,
        "Without deletion flags, keep project files and host session archives.",
        "Refuses while Factory results are not applied, or an apply to your checkout is unfinished.",
        "Guarded disposal requires the full workspace ID and typed terminal confirmation.",
        "Use --cleanup to review stale workspaces with missing projects. Host archives are retained.",
    ),
    "credentials": (
        _WORKSPACE_NOTE,
        "Without policy options, show the selected or default forwarding policy and credential names only.",
        "Modes are 'none' (no host env/vault forwarding; default for standalone), 'env', 'selected', and 'vault'.",
        "Global vault and isolated none modes do not take name lists; use --clear-credentials when switching from named selections.",
    ),
    "upgrade": (
        "Run on the host as a regular user. Updates require a supported launcher installation.",
        "Successful explicit channel choices are remembered; previews do not save them.",
        "Use --auto-update separately from release selection options.",
    ),
    "status": (
        "'oc-box --status' is equivalent.",
        "With no workspace selector, report all registered workspaces.",
    ),
    "list": (
        "Lists every registration; STATUS describes project or marker health, not container state.",
    ),
    "distros": (
        "Shows supported container image references and marks the host default.",
    ),
}
_COMMAND_EXAMPLES = {
    "create": "oc-box create --project ~/devel/demo --standalone --opencode-version 2.5.1",
    "start": "oc-box start --project ~/devel/demo --new",
    "reset": "oc-box reset --plan --project ~/devel/demo --cpus 8",
    "stop": "oc-box stop --project ~/devel/demo",
    "sync": "oc-box sync --project ~/devel/demo",
    "terminal": "oc-box terminal --project ~/devel/demo --session ses_example",
    "repair": "oc-box repair --workspace WORKSPACE_ID",
    "purge": "oc-box purge --workspace WORKSPACE_ID",
    "credentials": "oc-box credentials --project ~/devel/demo",
    "upgrade": "oc-box upgrade --devel --check",
    "status": "oc-box status --project ~/devel/demo --table",
}
_COMMAND_DESCRIPTIONS = {
    name: description
    for _, commands in _COMMAND_GROUPS
    for name, description in commands
}


class _LauncherHelpAction(argparse.Action):
    def __init__(
        self,
        option_strings,
        dest=argparse.SUPPRESS,
        default=argparse.SUPPRESS,
        help=None,
    ):
        super().__init__(option_strings, dest, nargs=0, default=default, help=help)

    def __call__(self, parser, namespace, values, option_string=None):
        command = getattr(namespace, "command", None)
        if command is DEFAULT_COMMAND:
            command = None
        if command in (None, "start") and getattr(namespace, "status", False):
            command = "status"
        if command is None:
            parser.print_help()
        else:
            print(parser.format_command_help(command), end="")
        parser.exit()


class LauncherParser(argparse.ArgumentParser):
    """Keep the launcher grammar, but scope help to an explicitly parsed command."""

    def __init__(self, *args, **kwargs):
        kwargs["add_help"] = False
        super().__init__(*args, **kwargs)
        self.add_argument(
            "-h",
            "--help",
            action=_LauncherHelpAction,
            dest=argparse.SUPPRESS,
            help="show this help message and exit",
        )

    def parse_known_args(self, args=None, namespace=None):
        if args is None:
            args = sys.argv[1:]
        args = list(args)
        # A bare verbosity flag must not consume a following launcher command.
        # The optional level can always be supplied explicitly with '='.
        for index, arg in enumerate(args):
            if arg == "--":
                break
            if arg in ("--ve", "--ver", "--vers"):
                args[index] = "--version"
            elif arg.partition("=")[0] == "--t":
                # This spelling selected upgrade --tui before --table existed.
                args[index] = "--tui" + arg[len("--t") :]
            elif arg.partition("=")[0] == "--w":
                # Preserve the historical --w shorthand for --workspace alongside --without-*.
                args[index] = "--workspace" + arg[len("--w") :]
            elif (
                arg in ("--verb", "--verbo", "--verbos", "--verbose")
                and index + 1 < len(args)
                and args[index + 1] in _COMMAND_DESCRIPTIONS
            ):
                args[index] = "--verbose=all"
        namespace, extras = super().parse_known_args(args, namespace)
        if getattr(namespace, "command", None) is DEFAULT_COMMAND:
            namespace.command = "start"
        return namespace, extras

    def _actions_for(self, keys):
        return [
            action
            for key in keys
            for action in self._actions
            if action.help is not argparse.SUPPRESS
            and (key == action.dest or key in action.option_strings)
        ]

    @staticmethod
    def _add_help_group(formatter, title, actions):
        if actions:
            formatter.start_section(title)
            formatter.add_arguments(actions)
            formatter.end_section()

    def format_help(self):
        formatter = self._get_formatter()
        formatter.add_usage("%(prog)s [COMMAND] [OPTIONS]", (), ())
        formatter.add_text(self.description)
        for title, commands in _COMMAND_GROUPS:
            # Presentation-only positionals align and wrap the command index.
            rows = [
                argparse.Action((), name, help=description)
                for name, description in commands
            ]
            self._add_help_group(formatter, title, rows)
        self._add_help_group(
            formatter,
            "Informational options",
            self._actions_for(("-h", "about", "version", "status")),
        )
        formatter.add_text(
            "Run '%(prog)s COMMAND --help' for command options. "
            "Without a command, '%(prog)s' defaults to start."
        )
        return formatter.format_help()

    def _command_sections(self, command):
        return [
            (title, self._actions_for(keys))
            for title, keys in (
                _OPTION_GROUPS[name] for name in (*_COMMAND_SCOPES[command], "help")
            )
        ]

    def command_option_strings(self, command: str) -> set[str]:
        """Return the visible launcher flags, or an empty set for dedicated commands."""
        if command not in _COMMAND_SCOPES:
            return set()
        return {
            option
            for _, actions in self._command_sections(command)
            for action in actions
            for option in action.option_strings
        }

    def format_command_help(self, command: str) -> str:
        formatter = self.formatter_class(prog=f"{self.prog} {command}")
        if command not in _COMMAND_SCOPES:
            # Dedicated parsers handle command-first help. Do not dispatch or
            # import them if the launcher saw a legacy selector-first spelling.
            formatter.add_text(
                f"Put the command first for its help: '{self.prog} {command} --help'."
            )
            return formatter.format_help()

        sections = self._command_sections(command)
        actions = [action for _, group_actions in sections for action in group_actions]
        # Keep small usages explicit, but list longer sets of flags just once,
        # in their respective sections.
        usage = "%(prog)s [OPTIONS]" if len(actions) > 6 else None
        formatter.add_usage(usage, actions, self._mutually_exclusive_groups)
        formatter.add_text(_COMMAND_DESCRIPTIONS[command])
        for title, group_actions in sections:
            self._add_help_group(formatter, title, group_actions)
        formatter.add_text(" ".join(_COMMAND_NOTES.get(command, ())))
        if command in _COMMAND_EXAMPLES:
            formatter.add_text("Example: " + _COMMAND_EXAMPLES[command])
        return formatter.format_help()
