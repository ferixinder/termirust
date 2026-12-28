//! Translations. Every text is a [`Msg`] variant, so a missing or misspelled key is a
//! compile error or a failing test instead of a gap in the UI.

use fluent_bundle::concurrent::FluentBundle;
use fluent_bundle::{FluentArgs, FluentResource, FluentValue};
use unic_langid::{LanguageIdentifier, langid};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Locale {
    English,
    Turkish,
}

impl Locale {
    pub const ALL: [Self; 2] = [Self::English, Self::Turkish];

    /// The system language, or English when it is not supported.
    pub fn system() -> Self {
        sys_locale::get_locale().map_or(Self::English, |tag| Self::from_tag(&tag))
    }

    pub fn from_tag(tag: &str) -> Self {
        match tag.split(['-', '_']).next() {
            Some(lang) if lang.eq_ignore_ascii_case("tr") => Self::Turkish,
            _ => Self::English,
        }
    }

    /// The language's name in that language.
    pub fn name(self) -> &'static str {
        match self {
            Self::English => "English",
            Self::Turkish => "Türkçe",
        }
    }

    pub fn tag(self) -> &'static str {
        match self {
            Self::English => "en",
            Self::Turkish => "tr",
        }
    }

    fn id(self) -> LanguageIdentifier {
        match self {
            Self::English => langid!("en"),
            Self::Turkish => langid!("tr"),
        }
    }

    fn source(self) -> &'static str {
        match self {
            Self::English => include_str!("../locales/en.ftl"),
            Self::Turkish => include_str!("../locales/tr.ftl"),
        }
    }
}

macro_rules! messages {
    ($($variant:ident => $id:literal,)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Msg {
            $($variant,)*
        }

        impl Msg {
            pub const ALL: &[Self] = &[$(Self::$variant,)*];

            fn id(self) -> &'static str {
                match self {
                    $(Self::$variant => $id,)*
                }
            }
        }
    };
}

messages! {
    Autocomplete => "autocomplete",
    CompletionHint => "completion-hint",
    CompletionFocus => "completion-focus",
    ClearHistory => "clear-history",
    HistoryCleared => "history-cleared",
    FromHistory => "from-history",
    FromSnippet => "from-snippet",
    Mosh => "mosh",
    MoshHint => "mosh-hint",
    MoshRoute => "mosh-route",
    MoshServer => "mosh-server",
    MoshSocket => "mosh-socket",
    MoshSilent => "mosh-silent",
    MoshNoReply => "mosh-no-reply",
    Backups => "backups",
    BackupHint => "backup-hint",
    BackupPassword => "backup-password",
    BackupExport => "backup-export",
    BackupRestore => "backup-restore",
    BackupSaved => "backup-saved",
    BackupAdded => "backup-added",
    BackupExisting => "backup-existing",
    BackupEmpty => "backup-empty",
    BackupInvalid => "backup-invalid",
    BackupUnreadable => "backup-unreadable",
    BackupNewer => "backup-newer",
    BackupLarge => "backup-large",
    BackupIo => "backup-io",
    Sync => "sync",
    SyncHint => "sync-hint",
    SyncCreate => "sync-create",
    SyncJoin => "sync-join",
    SyncRecover => "sync-recover",
    SyncCreateHint => "sync-create-hint",
    SyncSetupCode => "sync-setup-code",
    SyncJoinHint => "sync-join-hint",
    SyncInvitation => "sync-invitation",
    SyncRecoverHint => "sync-recover-hint",
    SyncRecoveryCode => "sync-recovery-code",
    SyncRecoverMoved => "sync-recover-moved",
    SyncEndpoint => "sync-endpoint",
    SyncEndpointHint => "sync-endpoint-hint",
    SyncEndpointCode => "sync-endpoint-code",
    SyncSecrets => "sync-secrets",
    SyncSecretsHint => "sync-secrets-hint",
    SyncScope => "sync-scope",
    SyncScopeAll => "sync-scope-all",
    SyncScopePicked => "sync-scope-picked",
    SyncScopeHint => "sync-scope-hint",
    SyncScopeQuestion => "sync-scope-question",
    SyncScopeAllHint => "sync-scope-all-hint",
    SyncHere => "sync-here",
    SyncHereCount => "sync-here-count",
    SyncHereQuestion => "sync-here-question",
    SyncHereHint => "sync-here-hint",
    SyncShare => "sync-share",
    SyncOrigin => "sync-origin",
    SyncLast => "sync-last",
    SyncRecoveryHint => "sync-recovery-hint",
    SyncRecoveryRepeat => "sync-recovery-repeat",
    SyncStart => "sync-start",
    SyncDetails => "sync-details",
    SyncFound => "sync-found",
    SyncFoundUnreadable => "sync-found-unreadable",
    SyncFoundReplaced => "sync-found-replaced",
    SyncFoundNewer => "sync-found-newer",
    SyncFoundPart => "sync-found-part",
    SyncFoundOld => "sync-found-old",
    SyncRestore => "sync-restore",
    SyncRestoreWithout => "sync-restore-without",
    SyncRestoreWith => "sync-restore-with",
    SyncDevices => "sync-devices",
    SyncThisDevice => "sync-this-device",
    SyncRemove => "sync-remove",
    SyncRemoveQuestion => "sync-remove-question",
    SyncRemoveHint => "sync-remove-hint",
    SyncInvite => "sync-invite",
    SyncNow => "sync-now",
    SyncTurnOff => "sync-turn-off",
    SyncTurnOffHint => "sync-turn-off-hint",
    SyncWaiting => "sync-waiting",
    SyncInvitationHint => "sync-invitation-hint",
    SyncDigitsHint => "sync-digits-hint",
    SyncDigitsSame => "sync-digits-same",
    SyncDigitsDifferent => "sync-digits-different",
    SyncConflicts => "sync-conflicts",
    SyncConflictsHint => "sync-conflicts-hint",
    SyncMine => "sync-mine",
    SyncTheirs => "sync-theirs",
    SyncKeepMine => "sync-keep-mine",
    SyncKeepTheirs => "sync-keep-theirs",
    SyncKeepBoth => "sync-keep-both",
    SyncDeleted => "sync-deleted",
    SyncProblemUnusable => "sync-problem-unusable",
    SyncProblemNewer => "sync-problem-newer",
    SyncProblemDiffers => "sync-problem-differs",
    SyncSkipped => "sync-skipped",
    SyncAccept => "sync-accept",
    SyncRepair => "sync-repair",
    SyncRepairHint => "sync-repair-hint",
    SyncTooLarge => "sync-too-large",
    SyncDeviceAdded => "sync-device-added",
    SyncDeviceRemoved => "sync-device-removed",
    SyncPasswordAdded => "sync-password-added",
    SyncPasswordRemoved => "sync-password-removed",
    SyncNewsHint => "sync-news-hint",
    SyncNewsSeen => "sync-news-seen",
    SyncErrorOffline => "sync-error-offline",
    SyncErrorRefused => "sync-error-refused",
    SyncErrorBusy => "sync-error-busy",
    SyncErrorFull => "sync-error-full",
    SyncErrorRemoved => "sync-error-removed",
    SyncErrorLeft => "sync-error-left",
    SyncErrorRollback => "sync-error-rollback",
    SyncErrorCode => "sync-error-code",
    SyncErrorExpired => "sync-error-expired",
    SyncErrorCancelled => "sync-error-cancelled",
    SyncErrorPaused => "sync-error-paused",
    SyncErrorTooOften => "sync-error-too-often",
    SyncErrorChanged => "sync-error-changed",
    SyncErrorAddress => "sync-error-address",
    SyncErrorName => "sync-error-name",
    SyncErrorWeak => "sync-error-weak",
    SyncErrorPassword => "sync-error-password",
    SyncErrorTaken => "sync-error-taken",
    SyncErrorRoom => "sync-error-room",
    SyncErrorLocked => "sync-error-locked",
    SyncErrorOldServer => "sync-error-old-server",
    SyncErrorAnswer => "sync-error-answer",
    SignIn => "sign-in",
    SignInHint => "sign-in-hint",
    SignInAddress => "sign-in-address",
    SignInName => "sign-in-name",
    SignInPassword => "sign-in-password",
    SignInOld => "sign-in-old",
    SignInWorking => "sign-in-working",
    SignInElsewhere => "sign-in-elsewhere",
    SignInTitle => "sign-in-title",
    SignInIsSet => "sign-in-is-set",
    SignInIsNot => "sign-in-is-not",
    SignInSet => "sign-in-set",
    SignInChange => "sign-in-change",
    SignInTurnOff => "sign-in-turn-off",
    SignInTurnOffHint => "sign-in-turn-off-hint",
    SignInSetHint => "sign-in-set-hint",
    SignInRemovedHint => "sign-in-removed-hint",
    SignInWarning => "sign-in-warning",
    SignInSuggest => "sign-in-suggest",
    SignInSuggestedHint => "sign-in-suggested-hint",
    SignInLater => "sign-in-later",
    SignInUnfinished => "sign-in-unfinished",
    SignInRemoving => "sign-in-removing",
    SignInDevice => "sign-in-device",
    SetupServer => "setup-server",
    SetupServerHint => "setup-server-hint",
    SetupServerDone => "setup-server-done",
    ImportOpenssh => "import-openssh",
    ImportPutty => "import-putty",
    ImportCsv => "import-csv",
    ImportMissing => "import-missing",
    ImportIo => "import-io",
    ImportLarge => "import-large",
    ImportEncoding => "import-encoding",
    ImportAddress => "import-address",
    FilePickerFailed => "file-picker-failed",
    ImportedKeys => "imported-keys",
    ImportedKnown => "imported-known",
    ImportedProxies => "imported-proxies",
    ImportedForwards => "imported-forwards",
    SkippedKnown => "skipped-known",
    SkippedProtocols => "skipped-protocols",
    SkippedMatch => "skipped-match",
    SkippedProxies => "skipped-proxies",
    NavCredentials => "nav-credentials",
    NavHosts => "nav-hosts",
    NavSnippets => "nav-snippets",
    NavKnownHosts => "nav-known-hosts",
    NavSettings => "nav-settings",
    TabClose => "tab-close",
    TabNewTerminal => "tab-new-terminal",
    Terminal => "terminal",
    TerminalStartFailed => "terminal-start-failed",
    TerminalExited => "terminal-exited",
    TerminalExitedUnknown => "terminal-exited-unknown",
    New => "new",
    Save => "save",
    Saved => "saved",
    Delete => "delete",
    DeleteQuestion => "delete-question",
    DeleteManyQuestion => "delete-many-question",
    DeleteGroupContent => "delete-group-content",
    DeleteGroupHint => "delete-group-hint",
    DeleteSyncedHint => "delete-synced-hint",
    DeleteKept => "delete-kept",
    DeleteFilesLeft => "delete-files-left",
    Selected => "selected",
    Edit => "edit",
    DeleteHint => "delete-hint",
    Cancel => "cancel",
    Connect => "connect",
    Continue => "continue",
    Restart => "restart",
    Reconnect => "reconnect",
    ConnectingTo => "connecting-to",
    SigningInTo => "signing-in-to",
    StepConnect => "step-connect",
    StepSignIn => "step-sign-in",
    StepOpen => "step-open",
    SelectAll => "select-all",
    RightClick => "right-click",
    RightClickHint => "right-click-hint",
    RightClickCopyPaste => "right-click-copy-paste",
    RightClickMenu => "right-click-menu",
    Updates => "updates",
    UpdatesHint => "updates-hint",
    UpdateInstalled => "update-installed",
    UpdateCheck => "update-check",
    UpdateNone => "update-none",
    UpdateFailed => "update-failed",
    UpdateAvailable => "update-available",
    UpdateOpen => "update-open",
    UpdateInstall => "update-install",
    UpdateInstalling => "update-installing",
    UpdateReady => "update-ready",
    UpdateRestart => "update-restart",
    UpdateInstallFailed => "update-install-failed",
    SetupTitle => "setup-title",
    SetupHint => "setup-hint",
    SetupDone => "setup-done",
    LoginTo => "login-to",
    LoginKeep => "login-keep",
    HostKeyNew => "host-key-new",
    HostKeyNewHint => "host-key-new-hint",
    HostKeyChanged => "host-key-changed",
    HostKeyChangedHint => "host-key-changed-hint",
    HostKeyFingerprint => "host-key-fingerprint",
    HostKeyOld => "host-key-old",
    HostKeyTrust => "host-key-trust",
    HostKeyReplace => "host-key-replace",
    ErrorHostMissing => "error-host-missing",
    ErrorJumpHostMissing => "error-jump-host-missing",
    ErrorProxyMissing => "error-proxy-missing",
    SshErrorDns => "ssh-error-dns",
    SshErrorConnect => "ssh-error-connect",
    SshErrorTimeout => "ssh-error-timeout",
    SshErrorProxy => "ssh-error-proxy",
    SshErrorHostKey => "ssh-error-host-key",
    SshErrorAuth => "ssh-error-auth",
    SshErrorKey => "ssh-error-key",
    SshErrorPassphrase => "ssh-error-passphrase",
    SshErrorAgent => "ssh-error-agent",
    SshErrorCancelled => "ssh-error-cancelled",
    SshErrorDisconnected => "ssh-error-disconnected",
    SshErrorProtocol => "ssh-error-protocol",
    Search => "search",
    SearchEmpty => "search-empty",
    Palette => "palette",
    PalettePlaceholder => "palette-placeholder",
    Home => "home",
    HomeGroups => "home-groups",
    None => "none",
    On => "on",
    Off => "off",
    Inherited => "inherited",
    HostsEmptyTitle => "hosts-empty-title",
    HostsEmptyBody => "hosts-empty-body",
    CredentialsEmptyTitle => "credentials-empty-title",
    CredentialsEmptyBody => "credentials-empty-body",
    SnippetsEmptyTitle => "snippets-empty-title",
    SnippetsEmptyBody => "snippets-empty-body",
    KnownHostsEmptyTitle => "known-hosts-empty-title",
    KnownHostsEmptyBody => "known-hosts-empty-body",
    Identities => "identities",
    Keys => "keys",
    HostNew => "host-new",
    HostCount => "host-count",
    GroupNew => "group-new",
    GroupToggle => "group-toggle",
    Address => "address",
    Port => "port",
    Name => "name",
    Group => "group",
    GroupParent => "group-parent",
    Login => "login",
    LoginHint => "login-hint",
    LoginOwn => "login-own",
    Identity => "identity",
    IdentityNew => "identity-new",
    Username => "username",
    Password => "password",
    Key => "key",
    Connection => "connection",
    JumpHost => "jump-host",
    StartupSnippet => "startup-snippet",
    AgentForwarding => "agent-forwarding",
    LegacyAlgorithms => "legacy-algorithms",
    Keepalive => "keepalive",
    Environment => "environment",
    Organisation => "organisation",
    Tags => "tags",
    Notes => "notes",
    UsedByCount => "used-by-count",
    KeyHint => "key-hint",
    KeyGenerate => "key-generate",
    KeyType => "key-type",
    KeyConfirm => "key-confirm",
    KeyMismatch => "key-mismatch",
    KeyWorking => "key-working",
    KeyFailed => "key-failed",
    KeyInstall => "key-install",
    KeyHost => "key-host",
    KeyPick => "key-pick",
    KeyInstallHint => "key-install-hint",
    KeySend => "key-send",
    KeySending => "key-sending",
    KeyPresent => "key-present",
    KeyWorks => "key-works",
    KeyKept => "key-kept",
    KeyStale => "key-stale",
    KeyRefused => "key-refused",
    KeyUse => "key-use",
    KeyShell => "key-shell",
    KeyVerify => "key-verify",
    KeyRsa => "key-rsa",
    KeyEd => "key-ed",
    KeyEc => "key-ec",
    KeyNew => "key-new",
    KeyLoadFile => "key-load-file",
    KeyShow => "key-show",
    KeyPrivate => "key-private",
    KeyPublic => "key-public",
    KeyPassphrase => "key-passphrase",
    KeyCertificate => "key-certificate",
    SnippetNew => "snippet-new",
    SnippetPackage => "snippet-package",
    SnippetScript => "snippet-script",
    KnownHostHint => "known-host-hint",
    ErrorAddress => "error-address",
    ErrorName => "error-name",
    ErrorPort => "error-port",
    ErrorChanged => "error-changed",
    ErrorNumber => "error-number",
    ErrorEnvironment => "error-environment",
    ErrorIdentityInUse => "error-identity-in-use",
    ErrorKeyInUse => "error-key-in-use",
    ErrorKeyFile => "error-key-file",
    ErrorKeyFormat => "error-key-format",
    SettingsAppearance => "settings-appearance",
    SettingsLanguage => "settings-language",
    SettingsImport => "settings-import",
    ThemeSystem => "theme-system",
    ThemeLight => "theme-light",
    ThemeDark => "theme-dark",
    MasterPassword => "master-password",
    MasterPasswordHint => "master-password-hint",
    PasswordCurrent => "password-current",
    PasswordNew => "password-new",
    PasswordRepeat => "password-repeat",
    PasswordAdd => "password-add",
    PasswordChange => "password-change",
    PasswordRemove => "password-remove",
    PasswordSet => "password-set",
    PasswordRemoved => "password-removed",
    PasswordEmpty => "password-empty",
    PasswordMismatch => "password-mismatch",
    Lock => "lock",
    Unlock => "unlock",
    UnlockTitle => "unlock-title",
    ImportTermius => "import-termius",
    ImportTermiusHint => "import-termius-hint",
    ImportRunning => "import-running",
    ImportDone => "import-done",
    ImportFailed => "import-failed",
    ImportNotInstalled => "import-not-installed",
    ImportNoKey => "import-no-key",
    ImportedHosts => "imported-hosts",
    ImportedGroups => "imported-groups",
    ImportedLogins => "imported-logins",
    ImportedSnippets => "imported-snippets",
    ImportSkipped => "import-skipped",
    VaultFailed => "vault-failed",
    VaultErrorLocked => "vault-error-locked",
    VaultErrorWrongPassword => "vault-error-wrong-password",
    VaultErrorKeyMissing => "vault-error-key-missing",
    VaultErrorDamaged => "vault-error-damaged",
    VaultErrorNewer => "vault-error-newer",
    VaultErrorKeychain => "vault-error-keychain",
    VaultErrorOther => "vault-error-other",
    NavNetwork => "nav-network",
    NetworkEmptyTitle => "network-empty-title",
    NetworkEmptyBody => "network-empty-body",
    Forwards => "forwards",
    Proxies => "proxies",
    ForwardNew => "forward-new",
    ForwardHost => "forward-host",
    ForwardKind => "forward-kind",
    ForwardLocal => "forward-local",
    ForwardRemote => "forward-remote",
    ForwardDynamic => "forward-dynamic",
    ForwardBind => "forward-bind",
    ForwardTarget => "forward-target",
    ForwardStarting => "forward-starting",
    ForwardClients => "forward-clients",
    ForwardFailed => "forward-failed",
    Start => "start-action",
    Stop => "stop",
    Run => "run",
    RawValues => "raw-values",
    InvalidValue => "invalid-value",
    SkipStartup => "skip-startup",
    RunHosts => "run-hosts",
    PickSnippet => "pick-snippet",
    OnlySsh => "only-ssh",
    BatchTime => "batch-time",
    BatchWaiting => "batch-waiting",
    BatchConnecting => "batch-connecting",
    BatchRunning => "batch-running",
    BatchExit => "batch-exit",
    BatchLogin => "batch-login",
    BatchFailed => "batch-failed",
    BatchOk => "batch-ok",
    BatchCancel => "batch-cancel",
    BatchCancelled => "batch-cancelled",
    BatchCut => "batch-cut",
    BatchRetry => "batch-retry",
    BatchCopy => "batch-copy",
    BatchState => "batch-state",
    BatchAll => "batch-all",
    BatchRun => "batch-run",
    BatchRunOne => "batch-run-one",
    BatchDuration => "batch-duration",
    SnippetPreview => "snippet-preview",
    BatchReview => "batch-review",
    BatchTimeout => "batch-timeout",
    BatchStale => "batch-stale",
    RunNoTerminal => "run-no-terminal",
    Proxy => "proxy",
    ProxyNew => "proxy-new",
    ProxyKind => "proxy-kind",
    ProxyCommand => "proxy-command",
    ProxyCommandHint => "proxy-command-hint",
    ProxyLoginHint => "proxy-login-hint",
    ErrorForwardHost => "error-forward-host",
    ErrorBindAddress => "error-bind-address",
    ErrorCommand => "error-command",
    ErrorProxyInUse => "error-proxy-in-use",
    ErrorNotSsh => "error-not-ssh",
    ErrorTelnetRoute => "error-telnet-route",
    ErrorSerial => "error-serial",
    ErrorBaud => "error-baud",
    Protocol => "protocol",
    SerialLine => "serial-line",
    SerialPort => "serial-port",
    Baud => "baud",
    DataBits => "data-bits",
    StopBits => "stop-bits",
    Parity => "parity",
    ParityEven => "parity-even",
    ParityOdd => "parity-odd",
    FlowControl => "flow-control",
    TelnetHint => "telnet-hint",
    SendBreak => "send-break",
    SplitRight => "split-right",
    SplitDown => "split-down",
    Broadcast => "broadcast",
    DetachTerminal => "detach-terminal",
    NavLogs => "nav-logs",
    LogsEmptyTitle => "logs-empty-title",
    LogsEmptyBody => "logs-empty-body",
    LogSessions => "log-sessions",
    LogIncomplete => "log-incomplete",
    LogFailed => "log-failed",
    LogFull => "log-full",
    LogStopped => "log-stopped",
    MissingEntry => "missing-entry",
    Files => "files",
    ThisComputer => "this-computer",
    FilesChoose => "files-choose",
    Open => "open",
    Ok => "ok",
    FilesSend => "files-send",
    FilesNewFolder => "files-new-folder",
    FilesRename => "files-rename",
    FilesPermissions => "files-permissions",
    FilesInvalidPermissions => "files-invalid-permissions",
    FilesHidden => "files-hidden",
    FilesUp => "files-up",
    FilesRefresh => "files-refresh",
    FilesPath => "files-path",
    FilesSize => "files-size",
    FilesModified => "files-modified",
    FilesEmpty => "files-empty",
    FilesCount => "files-count",
    FilesDeleteQuestion => "files-delete-question",
    FilesDisconnected => "files-disconnected",
    FilesMissing => "files-missing",
    FilesDenied => "files-denied",
    FilesExists => "files-exists",
    FilesInvalidName => "files-invalid-name",
    FilesTooLarge => "files-too-large",
    FilesWrongKind => "files-wrong-kind",
    FilesChanged => "files-changed",
    FilesAttributes => "files-attributes",
    FilesUnsupported => "files-unsupported",
    FilesFailed => "files-failed",
    FilesNotText => "files-not-text",
    CopyDone => "copy-done",
    CopySkipped => "copy-skipped",
    CopyCancelled => "copy-cancelled",
    CopyFailed => "copy-failed",
    CopyExists => "copy-exists",
    CopyPartial => "copy-partial",
    CopyOverwrite => "copy-overwrite",
    CopyKeepBoth => "copy-keep-both",
    CopySkip => "copy-skip",
    CopyResume => "copy-resume",
    CopyForAll => "copy-for-all",
    FilesNoSftp => "files-no-sftp",
    NavTemplates => "nav-templates",
    TemplatesEmptyTitle => "templates-empty-title",
    TemplatesEmptyBody => "templates-empty-body",
    TemplateNew => "template-new",
    TemplateSave => "template-save",
    TemplateNoTabs => "template-no-tabs",
    TemplateTabs => "template-tabs",
    TemplateTabCount => "template-tab-count",
    TemplatePaneCount => "template-pane-count",
    TemplateSkippedHosts => "template-skipped-hosts",
    TemplateAllMissing => "template-all-missing",
    TemplateEmpty => "template-empty",
    TemplateTooLarge => "template-too-large",
    TemplateSplitHorizontal => "template-split-horizontal",
    TemplateSplitVertical => "template-split-vertical",
    TemplateTabHeading => "template-tab-heading",
    Shortcuts => "shortcuts",
    ShortcutsHint => "shortcuts-hint",
    ShortcutsCustomize => "shortcuts-customize",
    ShortcutsWorkspace => "shortcuts-workspace",
    ShortcutsTerminal => "shortcuts-terminal",
    ShortcutPress => "shortcut-press",
    ShortcutReset => "shortcut-reset",
    ShortcutResetAll => "shortcut-reset-all",
    ShortcutUnusable => "shortcut-unusable",
    ShortcutConflicts => "shortcut-conflicts",
    ShortcutConflictsWith => "shortcut-conflicts-with",
    ShortcutNextPane => "shortcut-next-pane",
    ShortcutTogglePanel => "shortcut-toggle-panel",
    ShortcutCopy => "shortcut-copy",
    FontLarger => "font-larger",
    FontSmaller => "font-smaller",
    FontReset => "font-reset",
    FontSize => "font-size",
    TerminalFont => "terminal-font",
    FontDefault => "font-default",
    FindTerminal => "find-terminal",
    ShortcutPaste => "shortcut-paste",
    ShortcutFocusSuggestions => "shortcut-focus-suggestions",
    ShortcutPageUp => "shortcut-page-up",
    ShortcutPageDown => "shortcut-page-down",
}

pub struct I18n {
    locale: Locale,
    bundle: FluentBundle<FluentResource>,
}

impl I18n {
    pub fn new(locale: Locale) -> Self {
        let mut bundle = FluentBundle::new_concurrent(vec![locale.id()]);
        // Isolation marks show up as boxes in some fonts, and both languages run
        // left to right.
        bundle.set_use_isolating(false);
        // The files are compiled in and tests check that they parse without errors.
        let resource = FluentResource::try_new(locale.source().to_owned())
            .unwrap_or_else(|(partial, _)| partial);
        bundle.add_resource_overriding(resource);
        Self { locale, bundle }
    }

    pub fn locale(&self) -> Locale {
        self.locale
    }

    pub fn text(&self, msg: Msg) -> String {
        self.format(msg, None)
    }

    pub fn text_with<'a>(
        &self,
        msg: Msg,
        name: &'a str,
        value: impl Into<FluentValue<'a>>,
    ) -> String {
        let mut args = FluentArgs::new();
        args.set(name, value);
        self.format(msg, Some(&args))
    }

    fn format(&self, msg: Msg, args: Option<&FluentArgs>) -> String {
        let id = msg.id();
        match self.bundle.get_message(id).and_then(|m| m.value()) {
            Some(pattern) => self
                .bundle
                .format_pattern(pattern, args, &mut Vec::new())
                .into_owned(),
            None => id.to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// Message ids and the variables each one uses, in a form that can be compared.
    fn keys(locale: Locale) -> BTreeSet<(String, Vec<String>)> {
        // Longer messages continue on lines that are indented or close a brace.
        let mut messages: Vec<String> = Vec::new();
        for line in locale.source().lines() {
            match messages.last_mut() {
                Some(message) if line.starts_with([' ', '}']) => message.push_str(line),
                _ if line.is_empty() || line.starts_with('#') => {}
                _ => messages.push(line.to_owned()),
            }
        }
        messages
            .iter()
            .map(|line| {
                let (id, value) = line.split_once(" =").expect("a message");
                let mut vars: Vec<_> = value
                    .split('$')
                    .skip(1)
                    .filter_map(|v| v.split([' ', '}']).next().map(str::to_owned))
                    .collect();
                vars.sort();
                vars.dedup();
                (id.to_owned(), vars)
            })
            .collect()
    }

    #[test]
    fn all_locales_parse_and_have_the_same_messages() {
        for locale in Locale::ALL {
            assert!(
                FluentResource::try_new(locale.source().to_owned()).is_ok(),
                "{locale:?} has syntax errors"
            );
            assert_eq!(keys(locale), keys(Locale::English), "{locale:?}");
        }
    }

    #[test]
    fn code_and_files_use_the_same_messages() {
        let used: BTreeSet<_> = Msg::ALL.iter().map(|m| m.id().to_owned()).collect();
        let defined: BTreeSet<_> = keys(Locale::English).into_iter().map(|k| k.0).collect();
        assert_eq!(used, defined);
    }

    #[test]
    fn variables_are_filled_in() {
        let tr = I18n::new(Locale::Turkish);
        assert_eq!(
            tr.text_with(Msg::TerminalExited, "code", 7),
            "Program 7 çıkış koduyla sona erdi"
        );
        assert_eq!(tr.text(Msg::NavHosts), "Sunucular");
    }

    #[test]
    fn system_tags_map_to_locales() {
        assert_eq!(Locale::from_tag("tr-TR"), Locale::Turkish);
        assert_eq!(Locale::from_tag("tr_TR.UTF-8"), Locale::Turkish);
        assert_eq!(Locale::from_tag("de-DE"), Locale::English);
    }
}
