use crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers,
};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use lizard_mail_backend::http_api::MailClient;
use lizard_mail_backend::security_explanations::OPENPGP_KEY_GENERATION_INPUT_LIMIT;
use lizard_mail_backend::WorkflowView;
use lizard_mail_tui::app::{AppCommand, KeybindingPreset, MailApp, OpenPgpKeyEditorMode, Screen};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use std::error::Error;
use std::ffi::OsString;
use std::io;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let arguments = std::env::args_os().skip(1).collect::<Vec<_>>();
    if arguments.as_slice() == [OsString::from("--version")] {
        println!("lizard-mail-tui {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if arguments.as_slice() == [OsString::from("--help")]
        || arguments.as_slice() == [OsString::from("-h")]
    {
        println!("usage: lizard-mail-tui [--profile <directory>] [profile-directory]");
        println!("Without a path, Parr Mail uses the platform's per-user data directory.");
        return Ok(());
    }
    if arguments.first().is_some_and(|flag| flag == "--backend") {
        lizard_mail_backend::http_api::run_command(arguments.into_iter().skip(1))
            .await
            .map_err(|error| error.to_string())?;
        return Ok(());
    }
    if let [flag, profile] = arguments.as_slice() {
        if flag == "--backend-local" {
            lizard_mail_backend::http_api::run_local(PathBuf::from(profile))
                .await
                .map_err(|error| error.to_string())?;
            return Ok(());
        }
    }
    let profile = profile_from_arguments(&arguments)?;
    let backend = MailClient::connect_profile(&profile).await?;
    let remote = backend.is_remote();
    let mut app = MailApp::open(backend).await?;
    if !remote {
        app.enable_auto_sync();
    }

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableBracketedPaste)?;
    let guard = TerminalGuard;
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout))?;
    terminal.clear()?;

    let result = run(&mut terminal, &mut app).await;
    drop(terminal);
    drop(guard);
    result
}

async fn run(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut MailApp,
) -> Result<(), Box<dyn Error>> {
    while !app.quit {
        if let Err(error) = app.poll_background_tasks().await {
            app.status = Some(error.to_string());
        }
        let render_width = terminal.size()?.width.saturating_sub(2);
        app.prepare_reader_html(render_width).await;
        terminal.draw(|frame| lizard_mail_tui::ui::draw(frame, app))?;
        if !event::poll(Duration::from_millis(100))? {
            continue;
        }
        let command = match event::read()? {
            Event::Paste(value) if app.screen == Screen::CardDav => {
                Some(AppCommand::DirectoryPaste(Zeroizing::new(value)))
            }
            Event::Key(key) if app.screen == Screen::CardDav && key.kind == KeyEventKind::Press => {
                Some(AppCommand::DirectoryKey(key))
            }
            Event::Key(key)
                if key.kind == KeyEventKind::Press
                    && app.screen == Screen::Compose
                    && matches!(key.code, KeyCode::Char('e' | 'E'))
                    && key.modifiers.contains(KeyModifiers::CONTROL) =>
            {
                if let Err(error) = edit_compose_with_external_editor(terminal, app).await {
                    app.status = Some(format!("External editor failed: {error}"));
                }
                None
            }
            Event::Key(key) if key.kind == KeyEventKind::Press => command_for_with_preset(
                app.screen,
                key,
                app.management.preferences.keybinding_preset,
            ),
            Event::Paste(value)
                if matches!(
                    app.screen,
                    Screen::AccountEdit
                        | Screen::OnboardingEdit
                        | Screen::ContactEdit
                        | Screen::Compose
                        | Screen::ComposeAttachmentPath
                        | Screen::MessageExport
                        | Screen::SearchInput
                        | Screen::FolderEdit
                        | Screen::FolderDeleteConfirm
                        | Screen::CalendarAccountEdit
                        | Screen::CalendarEventEdit
                        | Screen::SnoozeEdit
                        | Screen::TagEdit
                        | Screen::SavedViewEdit
                        | Screen::FilterRuleEdit
                        | Screen::HeuristicEdit
                        | Screen::TaskEdit
                        | Screen::MetaContactEdit
                        | Screen::ContactTransfer
                        | Screen::OpenPgpKeyEdit
                        | Screen::StorageTransfer
                        | Screen::ExternalEditorEdit
                ) =>
            {
                Some(AppCommand::EditPaste(Zeroizing::new(value)))
            }
            _ => None,
        };
        if let Some(command) = command {
            let generating_key = matches!(command, AppCommand::OpenPgpSaveKey)
                && app
                    .management
                    .openpgp_key_editor
                    .as_ref()
                    .is_some_and(|editor| editor.mode == OpenPgpKeyEditorMode::GenerateSoftware);
            let result = if generating_key {
                generate_openpgp_key(terminal, app).await?
            } else {
                app.dispatch(command).await
            };
            if let Err(error) = result {
                app.status = Some(error.to_string());
            }
            if generating_key {
                terminal.draw(|frame| lizard_mail_tui::ui::draw(frame, app))?;
            }
            if let Some(url) = app.take_external_url_request() {
                if let Err(error) = open_default_browser(&url) {
                    app.status = Some(format!("Could not open the default browser: {error}"));
                }
            }
        }
    }
    Ok(())
}

async fn generate_openpgp_key(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut MailApp,
) -> io::Result<lizard_mail_backend::Result<()>> {
    let mut input = Zeroizing::new(String::new());
    terminal.draw(|frame| lizard_mail_tui::ui::draw_openpgp_key_generation(frame, &input))?;
    let mut generation = std::pin::pin!(app.dispatch(AppCommand::OpenPgpSaveKey));
    let poll_timeout = Duration::from_millis(1);
    let result = loop {
        tokio::select! {
            result = &mut generation => break result,
            _ = tokio::time::sleep(Duration::from_millis(25)) => {
                let mut redraw = false;
                for _ in 0..32 {
                    if !event::poll(poll_timeout)? {
                        break;
                    }
                    match event::read()? {
                        Event::Resize(..) => redraw = true,
                        Event::Key(key)
                            if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) =>
                        {
                            match (key.code, key.modifiers) {
                                (KeyCode::Char(character), KeyModifiers::NONE | KeyModifiers::SHIFT)
                                    if !character.is_control()
                                        && input.len() + character.len_utf8() <= OPENPGP_KEY_GENERATION_INPUT_LIMIT =>
                                {
                                    input.push(character);
                                    redraw = true;
                                }
                                (KeyCode::Backspace, KeyModifiers::NONE) => {
                                    redraw |= input.pop().is_some();
                                }
                                _ => {}
                            }
                        }
                        _ => {}
                    }
                }
                if redraw {
                    terminal.draw(|frame| lizard_mail_tui::ui::draw_openpgp_key_generation(frame, &input))?;
                }
            }
        }
    };
    // Finish consuming input queued while the generation box was visible.
    while event::poll(poll_timeout)? {
        event::read()?;
    }
    Ok(result)
}

static EXTERNAL_EDITOR_NONCE: AtomicU64 = AtomicU64::new(0);

async fn edit_compose_with_external_editor(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut MailApp,
) -> io::Result<()> {
    const MAX_EXTERNAL_BODY_BYTES: u64 = 10 * 1024 * 1024;
    let Some(editor_path) = app.management.preferences.external_editor.as_deref() else {
        app.status = Some("Configure an external editor under P → Appearance first".into());
        return Ok(());
    };
    let Some(compose) = app.compose_editor.as_ref() else {
        return Ok(());
    };
    let mut path = std::env::temp_dir();
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    path.push(format!(
        "lizard-mail-compose-{}-{timestamp}-{}.txt",
        std::process::id(),
        EXTERNAL_EDITOR_NONCE.fetch_add(1, Ordering::Relaxed)
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&path)?;
    if let Err(error) = file
        .write_all(compose.body.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = std::fs::remove_file(&path);
        return Err(error);
    }
    drop(file);

    disable_raw_mode()?;
    execute!(
        terminal.backend_mut(),
        DisableBracketedPaste,
        LeaveAlternateScreen
    )?;
    let process_result = Command::new(editor_path).arg(&path).status();
    let restore_result = (|| -> io::Result<()> {
        execute!(
            terminal.backend_mut(),
            EnterAlternateScreen,
            EnableBracketedPaste
        )?;
        enable_raw_mode()?;
        terminal.clear()?;
        Ok(())
    })();
    if let Err(error) = restore_result {
        let _ = std::fs::remove_file(&path);
        return Err(error);
    }
    let status = match process_result {
        Ok(status) => status,
        Err(error) => {
            let _ = std::fs::remove_file(&path);
            return Err(error);
        }
    };
    if !status.success() {
        let _ = std::fs::remove_file(&path);
        return Err(io::Error::other(format!(
            "editor exited with status {status}"
        )));
    }
    let body_result = async {
        let metadata = tokio::fs::metadata(&path).await?;
        if metadata.len() > MAX_EXTERNAL_BODY_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "edited message exceeds the 10 MiB composer limit",
            ));
        }
        tokio::fs::read_to_string(&path).await
    }
    .await;
    let _ = tokio::fs::remove_file(&path).await;
    let body = body_result?;
    if let Some(compose) = &mut app.compose_editor {
        compose.body = body;
    }
    app.status = Some("Message body updated from the external editor".into());
    Ok(())
}

fn command_for_with_preset(
    screen: Screen,
    key: KeyEvent,
    preset: KeybindingPreset,
) -> Option<AppCommand> {
    if preset == KeybindingPreset::Emacs && emacs_navigation_screen(screen) {
        match (key.code, key.modifiers) {
            (KeyCode::Char('n' | 'N'), modifiers) if modifiers.contains(KeyModifiers::CONTROL) => {
                return Some(AppCommand::Next);
            }
            (KeyCode::Char('p' | 'P'), modifiers) if modifiers.contains(KeyModifiers::CONTROL) => {
                return Some(AppCommand::Previous);
            }
            _ => {}
        }
    }
    command_for(screen, key)
}

fn emacs_navigation_screen(screen: Screen) -> bool {
    matches!(
        screen,
        Screen::Queue(_)
            | Screen::Accounts
            | Screen::Contacts
            | Screen::Folders
            | Screen::FolderMessages
            | Screen::SearchResults
            | Screen::SavedViews
            | Screen::Tags
            | Screen::MessageTags
            | Screen::Rules
            | Screen::CalendarAccounts
            | Screen::Calendars
            | Screen::CalendarEvents
            | Screen::OutgoingDrafts
            | Screen::OutgoingOutbox
            | Screen::OutgoingSent
    )
}

fn command_for(screen: Screen, key: KeyEvent) -> Option<AppCommand> {
    if matches!(key.code, KeyCode::Char('c' | 'C')) && key.modifiers.contains(KeyModifiers::CONTROL)
    {
        return Some(AppCommand::Quit);
    }
    if screen == Screen::SearchInput {
        return match (key.code, key.modifiers) {
            (KeyCode::Esc, _) => Some(AppCommand::SearchCancel),
            (KeyCode::Enter, _) => Some(AppCommand::SearchSubmit),
            (KeyCode::Backspace, _) => Some(AppCommand::EditBackspace),
            (KeyCode::Char(character), KeyModifiers::NONE | KeyModifiers::SHIFT) => {
                Some(AppCommand::EditCharacter(character))
            }
            _ => None,
        };
    }
    if screen == Screen::TaskEdit {
        return match (key.code, key.modifiers) {
            (KeyCode::Esc, _) => Some(AppCommand::Back),
            (KeyCode::Enter, _) => Some(AppCommand::TaskSave),
            (KeyCode::Backspace, _) => Some(AppCommand::EditBackspace),
            (KeyCode::Char(character), KeyModifiers::NONE | KeyModifiers::SHIFT) => {
                Some(AppCommand::EditCharacter(character))
            }
            _ => None,
        };
    }
    if screen == Screen::MetaContactEdit {
        return match (key.code, key.modifiers) {
            (KeyCode::Esc, _) => Some(AppCommand::Back),
            (KeyCode::Tab | KeyCode::Down, _) => Some(AppCommand::EditNextField),
            (KeyCode::BackTab | KeyCode::Up, _) => Some(AppCommand::EditPreviousField),
            (KeyCode::Char('s' | 'S'), modifiers) if modifiers.contains(KeyModifiers::CONTROL) => {
                Some(AppCommand::MetaContactSave)
            }
            (KeyCode::Char(' '), _) => Some(AppCommand::EditSpace),
            (KeyCode::Backspace, _) => Some(AppCommand::EditBackspace),
            (KeyCode::Char(character), KeyModifiers::NONE | KeyModifiers::SHIFT) => {
                Some(AppCommand::EditCharacter(character))
            }
            _ => None,
        };
    }
    if screen == Screen::Help {
        return match key.code {
            KeyCode::Esc | KeyCode::Char('q') => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::ReaderScrollDown),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::ReaderScrollUp),
            KeyCode::PageDown | KeyCode::Char(' ') => Some(AppCommand::ReaderPageDown),
            KeyCode::PageUp => Some(AppCommand::ReaderPageUp),
            KeyCode::Home | KeyCode::Char('g') => Some(AppCommand::ReaderScrollTop),
            KeyCode::End | KeyCode::Char('G') => Some(AppCommand::ReaderScrollBottom),
            _ => None,
        };
    }
    if matches!(
        screen,
        Screen::TagEdit | Screen::SnoozeEdit | Screen::ContactTransfer
    ) {
        return match (key.code, key.modifiers) {
            (KeyCode::Esc, _) => Some(AppCommand::Back),
            (KeyCode::Enter, _) if screen == Screen::TagEdit => Some(AppCommand::TagSave),
            (KeyCode::Enter, _) if screen == Screen::SnoozeEdit => Some(AppCommand::SnoozeConfirm),
            (KeyCode::Enter, _) => Some(AppCommand::ContactTransferConfirm),
            (KeyCode::Char(' '), _) if screen == Screen::ContactTransfer => {
                Some(AppCommand::ContactTransferToggle)
            }
            (KeyCode::Char('t' | 'T'), _) if screen == Screen::SnoozeEdit => {
                Some(AppCommand::SnoozePresetDays(1))
            }
            (KeyCode::Char('w' | 'W'), _) if screen == Screen::SnoozeEdit => {
                Some(AppCommand::SnoozePresetDays(7))
            }
            (KeyCode::Char('m' | 'M'), _) if screen == Screen::SnoozeEdit => {
                Some(AppCommand::SnoozePresetDays(30))
            }
            (KeyCode::Backspace, _) => Some(AppCommand::EditBackspace),
            (KeyCode::Char(character), KeyModifiers::NONE | KeyModifiers::SHIFT) => {
                Some(AppCommand::EditCharacter(character))
            }
            _ => None,
        };
    }
    if screen == Screen::SavedViewEdit {
        return match (key.code, key.modifiers) {
            (KeyCode::Esc, _) => Some(AppCommand::Back),
            (KeyCode::Tab | KeyCode::Down, _) => Some(AppCommand::EditNextField),
            (KeyCode::BackTab | KeyCode::Up, _) => Some(AppCommand::EditPreviousField),
            (KeyCode::Enter, _) => Some(AppCommand::SavedViewSave),
            (KeyCode::Backspace, _) => Some(AppCommand::EditBackspace),
            (KeyCode::Char(character), KeyModifiers::NONE | KeyModifiers::SHIFT) => {
                Some(AppCommand::EditCharacter(character))
            }
            _ => None,
        };
    }
    if matches!(screen, Screen::FilterRuleEdit | Screen::HeuristicEdit) {
        return match (key.code, key.modifiers) {
            (KeyCode::Esc, _) => Some(AppCommand::Back),
            (KeyCode::Tab | KeyCode::Down, _) => Some(AppCommand::EditNextField),
            (KeyCode::BackTab | KeyCode::Up, _) => Some(AppCommand::EditPreviousField),
            (KeyCode::Char('s' | 'S'), modifiers) if modifiers.contains(KeyModifiers::CONTROL) => {
                Some(AppCommand::RuleSave)
            }
            (KeyCode::Char(' '), _) => Some(AppCommand::EditSpace),
            (KeyCode::Enter, _) if screen == Screen::HeuristicEdit => {
                Some(AppCommand::EditCharacter('\n'))
            }
            (KeyCode::Backspace, _) => Some(AppCommand::EditBackspace),
            (KeyCode::Char(character), KeyModifiers::NONE | KeyModifiers::SHIFT) => {
                Some(AppCommand::EditCharacter(character))
            }
            _ => None,
        };
    }
    if screen == Screen::OnboardingReview {
        return match key.code {
            KeyCode::Enter => Some(AppCommand::OnboardingFinish),
            KeyCode::Char('r' | 'R') => Some(AppCommand::OnboardingRerun),
            KeyCode::Esc => Some(AppCommand::OnboardingFinish),
            _ => None,
        };
    }
    if matches!(
        screen,
        Screen::OutgoingDrafts | Screen::OutgoingOutbox | Screen::OutgoingSent
    ) {
        return match key.code {
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
            KeyCode::Char('d') if screen == Screen::OutgoingDrafts => {
                Some(AppCommand::OutgoingDrafts)
            }
            KeyCode::Char('d') => Some(AppCommand::OutgoingDrafts),
            KeyCode::Char('o') => Some(AppCommand::OutgoingOutbox),
            KeyCode::Char('s') => Some(AppCommand::OutgoingSent),
            KeyCode::Enter if screen == Screen::OutgoingDrafts => Some(AppCommand::OutgoingResume),
            KeyCode::Char('x') if screen == Screen::OutgoingDrafts => {
                Some(AppCommand::OutgoingDeleteDraft)
            }
            KeyCode::Char('r') if screen == Screen::OutgoingOutbox => {
                Some(AppCommand::OutgoingRetry)
            }
            KeyCode::Enter if screen == Screen::OutgoingOutbox => {
                Some(AppCommand::OutgoingReconnect)
            }
            KeyCode::Char('c') if screen == Screen::OutgoingOutbox => {
                Some(AppCommand::OutgoingCancel)
            }
            _ => None,
        };
    }
    if screen == Screen::SavedViews {
        return match key.code {
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
            KeyCode::Enter => Some(AppCommand::Open),
            KeyCode::Char('n' | 'N') => Some(AppCommand::SavedViewNew),
            KeyCode::Char('e' | 'E') => Some(AppCommand::SavedViewEdit),
            KeyCode::Char('d') => Some(AppCommand::SavedViewDelete),
            _ => None,
        };
    }
    if screen == Screen::Tags {
        return match key.code {
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
            KeyCode::Char('n' | 'N') => Some(AppCommand::TagNew),
            KeyCode::Enter | KeyCode::Char('r' | 'R') => Some(AppCommand::TagRename),
            KeyCode::Char('d') => Some(AppCommand::TagDelete),
            _ => None,
        };
    }
    if screen == Screen::MessageTags {
        return match key.code {
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
            KeyCode::Enter | KeyCode::Char(' ') => Some(AppCommand::MessageTagToggle),
            _ => None,
        };
    }
    if screen == Screen::ContactHistory {
        return match key.code {
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
            _ => None,
        };
    }
    if screen == Screen::ContactMerge {
        return match key.code {
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
            KeyCode::Enter => Some(AppCommand::ContactMergeConfirm),
            _ => None,
        };
    }
    if screen == Screen::ContactKeys {
        return match key.code {
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
            KeyCode::Char('a' | 'A') => Some(AppCommand::ContactKeyAccept),
            KeyCode::Char('r' | 'R') => Some(AppCommand::ContactKeyRetire),
            _ => None,
        };
    }
    if matches!(screen, Screen::SpamDeleteConfirm | Screen::SpamEmptyConfirm) {
        return match key.code {
            KeyCode::Char('y' | 'Y') if screen == Screen::SpamDeleteConfirm => {
                Some(AppCommand::SpamConfirmDeleteNow)
            }
            KeyCode::Char('y' | 'Y') => Some(AppCommand::SpamConfirmEmpty),
            KeyCode::Esc | KeyCode::Char('n' | 'N') => Some(AppCommand::Back),
            _ => None,
        };
    }
    if screen == Screen::MessageEvidence {
        return match key.code {
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::ReaderScrollDown),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::ReaderScrollUp),
            KeyCode::PageDown => Some(AppCommand::ReaderPageDown),
            KeyCode::PageUp => Some(AppCommand::ReaderPageUp),
            _ => None,
        };
    }
    if screen == Screen::CalendarEventDetail {
        return match key.code {
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::ReaderScrollDown),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::ReaderScrollUp),
            KeyCode::Char('e' | 'E') => Some(AppCommand::CalendarEventEditExisting),
            KeyCode::Char('d') => Some(AppCommand::CalendarEventDelete),
            _ => None,
        };
    }
    if screen == Screen::CalendarEventDeleteConfirm {
        return match key.code {
            KeyCode::Char('y' | 'Y') => Some(AppCommand::CalendarEventConfirmDelete),
            KeyCode::Esc | KeyCode::Char('n' | 'N') => Some(AppCommand::Back),
            _ => None,
        };
    }
    if screen == Screen::Rules {
        return match key.code {
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Tab => Some(AppCommand::RuleCycleTab),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
            KeyCode::Char('n' | 'N') => Some(AppCommand::RuleNew),
            KeyCode::Enter | KeyCode::Char('e' | 'E') => Some(AppCommand::RuleEdit),
            KeyCode::Char(' ') => Some(AppCommand::RuleToggle),
            KeyCode::Char('d') => Some(AppCommand::RuleDelete),
            KeyCode::Char('r' | 'R') => Some(AppCommand::RuleReplay),
            KeyCode::Char('u' | 'U') => Some(AppCommand::RuleUndo),
            _ => None,
        };
    }
    if screen == Screen::Settings {
        return match key.code {
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
            KeyCode::Enter => Some(AppCommand::SettingsOpen),
            _ => None,
        };
    }
    if screen == Screen::EncryptionSettings {
        return match key.code {
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
            KeyCode::Char('e' | 'E') => Some(AppCommand::EncryptionToggleSearch),
            KeyCode::Char('g') => Some(AppCommand::OpenPgpGenerateKey),
            KeyCode::Char('i') => Some(AppCommand::OpenPgpImportSecretKey),
            KeyCode::Char('n') => Some(AppCommand::OpenPgpRegisterGnuPg),
            KeyCode::Char('y' | 'Y') => Some(AppCommand::OpenPgpRegisterYubiKey),
            KeyCode::Char('p' | 'P') => Some(AppCommand::OpenPgpImportPublicCertificate),
            KeyCode::Enter => Some(AppCommand::OpenPgpSetDefaultProvider),
            KeyCode::Char('d') => Some(AppCommand::OpenPgpDeleteProvider),
            _ => None,
        };
    }
    if screen == Screen::OpenPgpKeyEdit {
        return match (key.code, key.modifiers) {
            (KeyCode::Esc, _) => Some(AppCommand::Back),
            (KeyCode::Tab | KeyCode::Down, _) => Some(AppCommand::EditNextField),
            (KeyCode::BackTab | KeyCode::Up, _) => Some(AppCommand::EditPreviousField),
            (KeyCode::Char('s' | 'S'), modifiers) if modifiers.contains(KeyModifiers::CONTROL) => {
                Some(AppCommand::OpenPgpSaveKey)
            }
            (KeyCode::Char(' '), _) => Some(AppCommand::EditSpace),
            (KeyCode::Backspace, _) => Some(AppCommand::EditBackspace),
            (KeyCode::Char(character), KeyModifiers::NONE | KeyModifiers::SHIFT) => {
                Some(AppCommand::EditCharacter(character))
            }
            _ => None,
        };
    }
    if screen == Screen::OpenPgpProviderDeleteConfirm {
        return match key.code {
            KeyCode::Char('y' | 'Y') => Some(AppCommand::OpenPgpConfirmDeleteProvider),
            KeyCode::Esc | KeyCode::Char('n' | 'N') => Some(AppCommand::Back),
            _ => None,
        };
    }
    if screen == Screen::StorageSettings {
        return match key.code {
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
            KeyCode::Char('o' | 'O') => Some(AppCommand::StorageCycleOffline),
            KeyCode::Char('r' | 'R') => Some(AppCommand::StorageCycleRetention),
            KeyCode::Char('s' | 'S') => Some(AppCommand::StorageCycleSpamRetention),
            KeyCode::Char('a' | 'A') => Some(AppCommand::StorageAudit),
            KeyCode::Char('b' | 'B') => Some(AppCommand::StorageBeginBackup),
            KeyCode::Char('e' | 'E') => Some(AppCommand::StorageBeginExport),
            KeyCode::Char('i' | 'I') => Some(AppCommand::StorageBeginImport),
            KeyCode::Char('q' | 'Q') => Some(AppCommand::StorageBeginQuota),
            _ => None,
        };
    }
    if screen == Screen::StorageTransfer {
        return match (key.code, key.modifiers) {
            (KeyCode::Esc, _) => Some(AppCommand::Back),
            (KeyCode::Enter, _) => Some(AppCommand::StorageConfirmTransfer),
            (KeyCode::Char('f' | 'F'), KeyModifiers::CONTROL) => {
                Some(AppCommand::StorageCycleTransferFormat)
            }
            (KeyCode::Backspace, _) => Some(AppCommand::EditBackspace),
            (KeyCode::Char(character), KeyModifiers::NONE | KeyModifiers::SHIFT) => {
                Some(AppCommand::EditCharacter(character))
            }
            _ => None,
        };
    }
    if screen == Screen::AttachmentSecuritySettings {
        return match key.code {
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Char('x' | 'X') | KeyCode::Enter => {
                Some(AppCommand::SecurityToggleExecutableAttachments)
            }
            _ => None,
        };
    }
    if screen == Screen::AppearanceSettings {
        return match key.code {
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Char('p' | 'P') => Some(AppCommand::AppearanceCyclePalette),
            KeyCode::Char('c' | 'C') => Some(AppCommand::AppearanceToggleCompact),
            KeyCode::Char('h' | 'H') => Some(AppCommand::AppearanceToggleHints),
            KeyCode::Char('l' | 'L') => Some(AppCommand::ActionCycleLayout),
            KeyCode::Char('k' | 'K') => Some(AppCommand::AppearanceCycleKeybindings),
            KeyCode::Char('e' | 'E') => Some(AppCommand::AppearanceEditExternalEditor),
            _ => None,
        };
    }
    if screen == Screen::ExternalEditorEdit {
        return match (key.code, key.modifiers) {
            (KeyCode::Esc, _) => Some(AppCommand::Back),
            (KeyCode::Enter, _) => Some(AppCommand::AppearanceSaveExternalEditor),
            (KeyCode::Backspace, _) => Some(AppCommand::EditBackspace),
            (KeyCode::Char(character), KeyModifiers::NONE | KeyModifiers::SHIFT) => {
                Some(AppCommand::EditCharacter(character))
            }
            _ => None,
        };
    }
    if screen == Screen::Compose {
        return match (key.code, key.modifiers) {
            (KeyCode::F(n @ 1..=5), _) => Some(AppCommand::CompleteRecipient(usize::from(n - 1))),
            (KeyCode::Esc, _) => Some(AppCommand::Back),
            (KeyCode::Tab | KeyCode::Down, _) => Some(AppCommand::EditNextField),
            (KeyCode::BackTab | KeyCode::Up, _) => Some(AppCommand::EditPreviousField),
            (KeyCode::Char('s' | 'S'), modifiers) if modifiers.contains(KeyModifiers::CONTROL) => {
                Some(AppCommand::ComposeSave)
            }
            (KeyCode::Char('a' | 'A'), modifiers) if modifiers.contains(KeyModifiers::CONTROL) => {
                Some(AppCommand::ComposeAttachments)
            }
            (KeyCode::Char('d' | 'D'), modifiers) if modifiers.contains(KeyModifiers::CONTROL) => {
                Some(AppCommand::ComposeSend)
            }
            (KeyCode::Enter, _) => Some(AppCommand::ComposeNewline),
            (KeyCode::Backspace, _) => Some(AppCommand::EditBackspace),
            (KeyCode::Char(character), KeyModifiers::NONE | KeyModifiers::SHIFT) => {
                Some(AppCommand::EditCharacter(character))
            }
            _ => None,
        };
    }
    if screen == Screen::ComposeAccount {
        return match key.code {
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
            KeyCode::Enter => Some(AppCommand::ComposeChooseAccount),
            _ => None,
        };
    }
    if screen == Screen::ComposeAttachments {
        return match key.code {
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
            KeyCode::Char('n' | 'N') | KeyCode::Enter => Some(AppCommand::ComposeAttachmentAdd),
            KeyCode::Char('d') | KeyCode::Delete => Some(AppCommand::ComposeAttachmentRemove),
            _ => None,
        };
    }
    if screen == Screen::ComposeAttachmentPath {
        return match (key.code, key.modifiers) {
            (KeyCode::Esc, _) => Some(AppCommand::Back),
            (KeyCode::Enter, _) => Some(AppCommand::ComposeAttachmentConfirm),
            (KeyCode::Backspace, _) => Some(AppCommand::EditBackspace),
            (KeyCode::Char(character), KeyModifiers::NONE | KeyModifiers::SHIFT) => {
                Some(AppCommand::EditCharacter(character))
            }
            _ => None,
        };
    }
    if screen == Screen::ComposeReview {
        return match key.code {
            KeyCode::Char('y' | 'Y') | KeyCode::Enter => Some(AppCommand::ComposeConfirmSend),
            KeyCode::Char('n' | 'N') | KeyCode::Esc => Some(AppCommand::Back),
            _ => None,
        };
    }
    if screen == Screen::MessageAttachments {
        return match key.code {
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
            KeyCode::Enter | KeyCode::Char('e') => Some(AppCommand::ExportSelectedAttachment),
            KeyCode::Char('p' | 'P') => Some(AppCommand::PreviewSelectedAttachment),
            KeyCode::Char('i' | 'I') => Some(AppCommand::InspectSelectedAttachment),
            KeyCode::Char('V') => Some(AppCommand::ShowRawMessage),
            _ => None,
        };
    }
    if screen == Screen::AttachmentReview {
        return match key.code {
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Enter | KeyCode::Char('e' | 'E') => Some(AppCommand::ConfirmAttachmentExport),
            _ => None,
        };
    }
    if screen == Screen::MessageExport {
        return match (key.code, key.modifiers) {
            (KeyCode::Esc, _) => Some(AppCommand::Back),
            (KeyCode::Enter, _) => Some(AppCommand::ConfirmFileExport),
            (KeyCode::Backspace, _) => Some(AppCommand::EditBackspace),
            (KeyCode::Char(character), KeyModifiers::NONE | KeyModifiers::SHIFT) => {
                Some(AppCommand::EditCharacter(character))
            }
            _ => None,
        };
    }
    if screen == Screen::RawMessage {
        return match key.code {
            KeyCode::Esc | KeyCode::Char('q') => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::ReaderScrollDown),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::ReaderScrollUp),
            KeyCode::PageUp => Some(AppCommand::ReaderPageUp),
            KeyCode::PageDown | KeyCode::Char(' ') => Some(AppCommand::ReaderPageDown),
            KeyCode::Home | KeyCode::Char('g') => Some(AppCommand::ReaderScrollTop),
            KeyCode::End | KeyCode::Char('G') => Some(AppCommand::ReaderScrollBottom),
            KeyCode::Char('e') => Some(AppCommand::ExportRawMessage),
            _ => None,
        };
    }
    if screen == Screen::CalendarAccountEdit {
        return match (key.code, key.modifiers) {
            (KeyCode::Esc, _) => Some(AppCommand::Back),
            (KeyCode::Tab | KeyCode::Down, _) => Some(AppCommand::EditNextField),
            (KeyCode::BackTab | KeyCode::Up, _) => Some(AppCommand::EditPreviousField),
            (KeyCode::Left | KeyCode::Right, _) => Some(AppCommand::EditToggleChoice),
            (KeyCode::Char(' '), KeyModifiers::NONE | KeyModifiers::SHIFT) => {
                Some(AppCommand::EditSpace)
            }
            (KeyCode::Enter, _) => Some(AppCommand::EditNextField),
            (KeyCode::Char('s' | 'S'), modifiers) if modifiers.contains(KeyModifiers::CONTROL) => {
                Some(AppCommand::CalendarAccountSave)
            }
            (KeyCode::Backspace, _) => Some(AppCommand::EditBackspace),
            (KeyCode::Char(character), KeyModifiers::NONE | KeyModifiers::SHIFT) => {
                Some(AppCommand::EditCharacter(character))
            }
            _ => None,
        };
    }
    if screen == Screen::CalendarEventEdit {
        return match (key.code, key.modifiers) {
            (KeyCode::Esc, _) => Some(AppCommand::Back),
            (KeyCode::Tab | KeyCode::Down, _) => Some(AppCommand::EditNextField),
            (KeyCode::BackTab | KeyCode::Up, _) => Some(AppCommand::EditPreviousField),
            (KeyCode::Left | KeyCode::Right, _) => Some(AppCommand::EditToggleChoice),
            (KeyCode::Char(' '), KeyModifiers::NONE | KeyModifiers::SHIFT) => {
                Some(AppCommand::EditSpace)
            }
            (KeyCode::Enter, _) => Some(AppCommand::EditNextField),
            (KeyCode::Char('s' | 'S'), modifiers) if modifiers.contains(KeyModifiers::CONTROL) => {
                Some(AppCommand::CalendarEventSave)
            }
            (KeyCode::Backspace, _) => Some(AppCommand::EditBackspace),
            (KeyCode::Char(character), KeyModifiers::NONE | KeyModifiers::SHIFT) => {
                Some(AppCommand::EditCharacter(character))
            }
            _ => None,
        };
    }
    if screen == Screen::CalendarEventCreated {
        return match key.code {
            KeyCode::Char('y' | 'Y') | KeyCode::Enter => Some(AppCommand::CalendarEventMarkDone),
            KeyCode::Char('n' | 'N') | KeyCode::Esc => Some(AppCommand::CalendarEventKeepOpen),
            _ => None,
        };
    }
    if screen == Screen::CalendarAccountDeleteConfirm {
        return match key.code {
            KeyCode::Char('y' | 'Y') => Some(AppCommand::CalendarAccountConfirmDelete),
            KeyCode::Char('n' | 'N') | KeyCode::Esc => {
                Some(AppCommand::CalendarAccountCancelDelete)
            }
            _ => None,
        };
    }
    if screen == Screen::CalendarAccounts {
        return match key.code {
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
            KeyCode::Char('n' | 'N') => Some(AppCommand::CalendarAccountNew),
            KeyCode::Char('e' | 'E') => Some(AppCommand::CalendarAccountEdit),
            KeyCode::Char('s' | 'S') => Some(AppCommand::CalendarAccountDiscover),
            KeyCode::Char('d') => Some(AppCommand::CalendarAccountDelete),
            KeyCode::Enter => Some(AppCommand::CalendarOpenAccount),
            _ => None,
        };
    }
    if screen == Screen::Calendars {
        return match key.code {
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
            KeyCode::Char('s' | 'S') => Some(AppCommand::CalendarSync),
            KeyCode::Enter => Some(AppCommand::CalendarOpenEvents),
            _ => None,
        };
    }
    if screen == Screen::CalendarEvents {
        return match key.code {
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
            KeyCode::Enter => Some(AppCommand::CalendarEventOpen),
            _ => None,
        };
    }
    if screen == Screen::AccountEdit {
        return match (key.code, key.modifiers) {
            (KeyCode::Esc, _) => Some(AppCommand::Back),
            (KeyCode::Tab | KeyCode::Down, _) => Some(AppCommand::EditNextField),
            (KeyCode::BackTab | KeyCode::Up, _) => Some(AppCommand::EditPreviousField),
            (KeyCode::Left | KeyCode::Right, _) => Some(AppCommand::EditToggleChoice),
            (KeyCode::Char(' '), KeyModifiers::NONE | KeyModifiers::SHIFT) => {
                Some(AppCommand::EditSpace)
            }
            (KeyCode::Enter, _) => Some(AppCommand::EditNextField),
            (KeyCode::Char('s' | 'S'), modifiers) if modifiers.contains(KeyModifiers::CONTROL) => {
                Some(AppCommand::AccountSave)
            }
            (KeyCode::Backspace, _) => Some(AppCommand::EditBackspace),
            (KeyCode::Char(character), KeyModifiers::NONE | KeyModifiers::SHIFT) => {
                Some(AppCommand::EditCharacter(character))
            }
            _ => None,
        };
    }
    if screen == Screen::OnboardingEdit {
        return match (key.code, key.modifiers) {
            (KeyCode::Esc, _) => Some(AppCommand::Back),
            (KeyCode::Enter, _) => Some(AppCommand::OnboardingSaveEdit),
            (KeyCode::Backspace, _) => Some(AppCommand::EditBackspace),
            (KeyCode::Char('r' | 'R'), KeyModifiers::CONTROL) => {
                Some(AppCommand::OnboardingToggleRoute)
            }
            (KeyCode::Char('k' | 'K'), KeyModifiers::CONTROL) => {
                Some(AppCommand::OnboardingCycleKind)
            }
            (KeyCode::Char('n' | 'N'), KeyModifiers::CONTROL) => {
                Some(AppCommand::OnboardingToggleNotify)
            }
            (KeyCode::Char('o' | 'O'), KeyModifiers::CONTROL) => {
                Some(AppCommand::OnboardingCycleRemoteContent)
            }
            (KeyCode::Char(character), KeyModifiers::NONE | KeyModifiers::SHIFT) => {
                Some(AppCommand::EditCharacter(character))
            }
            _ => None,
        };
    }
    if screen == Screen::ContactEdit {
        return match (key.code, key.modifiers) {
            (KeyCode::Esc, _) => Some(AppCommand::Back),
            (KeyCode::Tab | KeyCode::Down, _) => Some(AppCommand::EditNextField),
            (KeyCode::BackTab | KeyCode::Up, _) => Some(AppCommand::EditPreviousField),
            (KeyCode::Left | KeyCode::Right, _) => Some(AppCommand::EditToggleChoice),
            (KeyCode::Char(' '), KeyModifiers::NONE | KeyModifiers::SHIFT) => {
                Some(AppCommand::EditSpace)
            }
            (KeyCode::Enter, _) => Some(AppCommand::EditNextField),
            (KeyCode::Char('s' | 'S'), modifiers) if modifiers.contains(KeyModifiers::CONTROL) => {
                Some(AppCommand::ContactSave)
            }
            (KeyCode::Backspace, _) => Some(AppCommand::EditBackspace),
            (KeyCode::Char(character), KeyModifiers::NONE | KeyModifiers::SHIFT) => {
                Some(AppCommand::EditCharacter(character))
            }
            _ => None,
        };
    }
    if screen == Screen::FolderEdit {
        return match (key.code, key.modifiers) {
            (KeyCode::Esc, _) => Some(AppCommand::Back),
            (KeyCode::Enter, _) => Some(AppCommand::FolderSave),
            (KeyCode::Backspace, _) => Some(AppCommand::EditBackspace),
            (KeyCode::Char(character), KeyModifiers::NONE | KeyModifiers::SHIFT) => {
                Some(AppCommand::EditCharacter(character))
            }
            _ => None,
        };
    }
    if screen == Screen::FolderDeleteConfirm {
        return match (key.code, key.modifiers) {
            (KeyCode::Esc, _) => Some(AppCommand::Back),
            (KeyCode::Left | KeyCode::Up, _) => Some(AppCommand::FolderPreviousDeleteChoice),
            (KeyCode::Right | KeyCode::Down, _) => Some(AppCommand::FolderNextDeleteChoice),
            (KeyCode::Enter, _) => Some(AppCommand::FolderConfirmDelete),
            (KeyCode::Backspace, _) => Some(AppCommand::EditBackspace),
            (KeyCode::Char(character), KeyModifiers::NONE | KeyModifiers::SHIFT) => {
                Some(AppCommand::EditCharacter(character))
            }
            _ => None,
        };
    }
    if screen == Screen::FolderBind {
        return match key.code {
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Char('5') => Some(AppCommand::FolderBind(5)),
            KeyCode::Char('6') => Some(AppCommand::FolderBind(6)),
            KeyCode::Char('7') => Some(AppCommand::FolderBind(7)),
            KeyCode::Char('8') => Some(AppCommand::FolderBind(8)),
            KeyCode::Char('9') => Some(AppCommand::FolderBind(9)),
            KeyCode::Char('0') => Some(AppCommand::FolderBind(0)),
            _ => None,
        };
    }
    if screen == Screen::MessageMove {
        return match key.code {
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
            KeyCode::Enter => Some(AppCommand::MessageMoveConfirm),
            _ => None,
        };
    }
    if screen == Screen::SpamExplanation {
        return match key.code {
            KeyCode::Esc | KeyCode::Char('q') => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::ReaderScrollDown),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::ReaderScrollUp),
            KeyCode::PageUp => Some(AppCommand::ReaderPageUp),
            KeyCode::PageDown | KeyCode::Char(' ') => Some(AppCommand::ReaderPageDown),
            KeyCode::Home | KeyCode::Char('g') => Some(AppCommand::ReaderScrollTop),
            KeyCode::End | KeyCode::Char('G') => Some(AppCommand::ReaderScrollBottom),
            _ => None,
        };
    }
    if screen == Screen::SimilarityPreview {
        return match key.code {
            KeyCode::Esc | KeyCode::Char('n' | 'N') => Some(AppCommand::SimilarityCancel),
            KeyCode::Enter | KeyCode::Char('y' | 'Y') => Some(AppCommand::SimilarityConfirm),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
            KeyCode::Char('+' | '=') => Some(AppCommand::SimilarityStricter),
            KeyCode::Char('-' | '_') => Some(AppCommand::SimilarityBroader),
            _ => None,
        };
    }
    if screen == Screen::AccountDeleteConfirm {
        return match key.code {
            KeyCode::Char('y' | 'Y') => Some(AppCommand::AccountConfirmDelete),
            KeyCode::Char('X') => Some(AppCommand::AccountForceDelete),
            KeyCode::Char('n' | 'N') | KeyCode::Esc => Some(AppCommand::AccountCancelDelete),
            _ => None,
        };
    }
    if screen == Screen::LocalDeleteConfirm {
        return match key.code {
            KeyCode::Char('y' | 'Y') | KeyCode::Enter => Some(AppCommand::ConfirmLocalDelete),
            KeyCode::Char('n' | 'N') | KeyCode::Esc => Some(AppCommand::Back),
            _ => None,
        };
    }
    if screen == Screen::Accounts {
        return match key.code {
            KeyCode::Char('q') => Some(AppCommand::Quit),
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
            KeyCode::Char('n' | 'N') => Some(AppCommand::AccountNew),
            KeyCode::Char('J') => Some(AppCommand::AccountNewJmap),
            KeyCode::Enter | KeyCode::Char('e' | 'E') => Some(AppCommand::AccountEdit),
            KeyCode::Char('s' | 'S') => Some(AppCommand::AccountSync),
            KeyCode::Char('d') => Some(AppCommand::AccountDelete),
            KeyCode::Char('o' | 'O') => Some(AppCommand::OnboardingRerun),
            KeyCode::Char('?') => Some(AppCommand::Help),
            _ => None,
        };
    }
    if screen == Screen::Contacts {
        return match key.code {
            KeyCode::Char('s' | 'S') => Some(AppCommand::AddressBooks),
            KeyCode::Char('q') => Some(AppCommand::Quit),
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
            KeyCode::Char('n' | 'N') => Some(AppCommand::ContactNew),
            KeyCode::Enter | KeyCode::Char('e' | 'E') => Some(AppCommand::ContactEdit),
            KeyCode::Char('h' | 'H') => Some(AppCommand::ContactHistory),
            KeyCode::Char('K') => Some(AppCommand::ContactKeys),
            KeyCode::Char('b' | 'B') => Some(AppCommand::ContactGroups),
            KeyCode::Char('m' | 'M') => Some(AppCommand::ContactMerge),
            KeyCode::Char('v' | 'V') => Some(AppCommand::ContactTransfer),
            KeyCode::Char('g' | 'G') => Some(AppCommand::MetaContacts),
            KeyCode::Char('?') => Some(AppCommand::Help),
            _ => None,
        };
    }
    if screen == Screen::ContactGroups {
        return match key.code {
            KeyCode::Char('q') => Some(AppCommand::Quit),
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
            KeyCode::Char(' ') | KeyCode::Enter => Some(AppCommand::ContactGroupToggle),
            KeyCode::Char('?') => Some(AppCommand::Help),
            _ => None,
        };
    }
    if screen == Screen::MetaContacts {
        return match key.code {
            KeyCode::Char('q') => Some(AppCommand::Quit),
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
            KeyCode::Enter | KeyCode::Char('e' | 'E') => Some(AppCommand::MetaContactEdit),
            KeyCode::Char('n' | 'N') => Some(AppCommand::MetaContactNewGroup),
            KeyCode::Char('l' | 'L') => Some(AppCommand::MetaContactNewList),
            KeyCode::Char('m' | 'M') => Some(AppCommand::MetaContactMembers),
            KeyCode::Char('s' | 'S') => Some(AppCommand::MailingListSuggestions),
            KeyCode::Char('d') => Some(AppCommand::MetaContactDelete),
            KeyCode::Char('?') => Some(AppCommand::Help),
            _ => None,
        };
    }
    if screen == Screen::MetaContactMembers {
        return match key.code {
            KeyCode::Char('q') => Some(AppCommand::Quit),
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
            KeyCode::Char(' ') | KeyCode::Enter => Some(AppCommand::MetaContactToggleMember),
            KeyCode::Char('?') => Some(AppCommand::Help),
            _ => None,
        };
    }
    if screen == Screen::MailingListSuggestions {
        return match key.code {
            KeyCode::Char('q') => Some(AppCommand::Quit),
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
            KeyCode::Char('y' | 'Y') | KeyCode::Enter => Some(AppCommand::MailingListAccept),
            KeyCode::Char('n' | 'N') => Some(AppCommand::MailingListDismiss),
            KeyCode::Char('?') => Some(AppCommand::Help),
            _ => None,
        };
    }
    if screen == Screen::MetaContactPeople {
        return match key.code {
            KeyCode::Char('q') => Some(AppCommand::Quit),
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
            KeyCode::Enter => Some(AppCommand::Open),
            KeyCode::Char('/') => Some(AppCommand::SearchStart),
            KeyCode::Char('?') => Some(AppCommand::Help),
            _ => None,
        };
    }
    if screen == Screen::Folders {
        return match key.code {
            KeyCode::Char('q') => Some(AppCommand::Quit),
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
            KeyCode::Enter => Some(AppCommand::Open),
            KeyCode::Char('b' | 'B') => Some(AppCommand::FolderBeginBind),
            KeyCode::Char('n' | 'N') => Some(AppCommand::FolderNew),
            KeyCode::Char('r' | 'R') => Some(AppCommand::FolderRename),
            KeyCode::Char('d') => Some(AppCommand::FolderDelete),
            KeyCode::Char('s' | 'S') => Some(AppCommand::FolderToggleSubscription),
            KeyCode::Char('5') => Some(AppCommand::FolderOpenShortcut(5)),
            KeyCode::Char('6') => Some(AppCommand::FolderOpenShortcut(6)),
            KeyCode::Char('7') => Some(AppCommand::FolderOpenShortcut(7)),
            KeyCode::Char('8') => Some(AppCommand::FolderOpenShortcut(8)),
            KeyCode::Char('9') => Some(AppCommand::FolderOpenShortcut(9)),
            KeyCode::Char('0') => Some(AppCommand::FolderOpenShortcut(0)),
            KeyCode::Char('?') => Some(AppCommand::Help),
            _ => None,
        };
    }
    if screen == Screen::FolderMessages {
        return match key.code {
            KeyCode::Char('q') => Some(AppCommand::Quit),
            KeyCode::Esc => Some(AppCommand::Back),
            KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
            KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
            KeyCode::Enter => Some(AppCommand::Open),
            KeyCode::Tab => Some(AppCommand::ToggleWarmListMode),
            KeyCode::Char('f' | 'F') => Some(AppCommand::Folders),
            KeyCode::Char('/') => Some(AppCommand::SearchStart),
            KeyCode::Char('m') => Some(AppCommand::MessageMoveStart),
            KeyCode::Char('N') => Some(AppCommand::TaskStart),
            KeyCode::Delete | KeyCode::Char('x') => Some(AppCommand::TrashMessage),
            KeyCode::Char('!') => Some(AppCommand::ReportMalicious),
            KeyCode::Char('5') => Some(AppCommand::FolderOpenShortcut(5)),
            KeyCode::Char('6') => Some(AppCommand::FolderOpenShortcut(6)),
            KeyCode::Char('7') => Some(AppCommand::FolderOpenShortcut(7)),
            KeyCode::Char('8') => Some(AppCommand::FolderOpenShortcut(8)),
            KeyCode::Char('9') => Some(AppCommand::FolderOpenShortcut(9)),
            KeyCode::Char('0') => Some(AppCommand::FolderOpenShortcut(0)),
            KeyCode::Char('?') => Some(AppCommand::Help),
            _ => None,
        };
    }
    if screen == Screen::Reader {
        let command = match key.code {
            KeyCode::Tab => Some(AppCommand::ReaderNextLink),
            KeyCode::BackTab => Some(AppCommand::ReaderPreviousLink),
            KeyCode::Enter => Some(AppCommand::ReaderOpenLink),
            KeyCode::Up => Some(AppCommand::ReaderPrevious),
            KeyCode::Down => Some(AppCommand::ReaderNext),
            KeyCode::Char('k') => Some(AppCommand::ReaderScrollUp),
            KeyCode::Char('j') => Some(AppCommand::ReaderScrollDown),
            KeyCode::PageUp => Some(AppCommand::ReaderPageUp),
            KeyCode::PageDown | KeyCode::Char(' ') => Some(AppCommand::ReaderPageDown),
            KeyCode::Home | KeyCode::Char('g') => Some(AppCommand::ReaderScrollTop),
            KeyCode::End | KeyCode::Char('G') => Some(AppCommand::ReaderScrollBottom),
            KeyCode::Char('r') => Some(AppCommand::Reply),
            KeyCode::Char('R') => Some(AppCommand::ReplyAll),
            KeyCode::Char('F') => Some(AppCommand::Forward),
            KeyCode::Char('t') => Some(AppCommand::ShowAttachments),
            KeyCode::Char('V') => Some(AppCommand::ShowRawMessage),
            KeyCode::Char('v') => Some(AppCommand::CalendarEventFromMessage),
            KeyCode::Char('i') => Some(AppCommand::MessageEvidence),
            KeyCode::Char('T') => Some(AppCommand::MessageTags),
            KeyCode::Char('m') => Some(AppCommand::MessageMoveStart),
            KeyCode::Delete | KeyCode::Char('x') => Some(AppCommand::TrashMessage),
            KeyCode::Char('c') => Some(AppCommand::ContactAddSender),
            KeyCode::Char('p') => Some(AppCommand::ContactProfile),
            KeyCode::Char('!') => Some(AppCommand::ReportMalicious),
            KeyCode::Char('e') => Some(AppCommand::ExplainSpam),
            KeyCode::Char('h') => Some(AppCommand::RescueSpam),
            _ => None,
        };
        if command.is_some() {
            return command;
        }
    }

    match key.code {
        KeyCode::Char('q') => Some(AppCommand::Quit),
        KeyCode::Esc => Some(AppCommand::Back),
        KeyCode::Down | KeyCode::Char('j') => Some(AppCommand::Next),
        KeyCode::Up | KeyCode::Char('k') => Some(AppCommand::Previous),
        KeyCode::Enter => Some(AppCommand::Open),
        KeyCode::Tab
            if matches!(
                screen,
                Screen::Queue(WorkflowView::WarmAction | WorkflowView::WarmFyi)
            ) =>
        {
            Some(AppCommand::ToggleWarmListMode)
        }
        KeyCode::Char('1') => Some(AppCommand::WarmAction),
        KeyCode::Char('2') => Some(AppCommand::WarmFyi),
        KeyCode::Char('3') => Some(AppCommand::Cold),
        KeyCode::Char('4') => Some(AppCommand::Spam),
        KeyCode::Char('5') => Some(AppCommand::FolderOpenShortcut(5)),
        KeyCode::Char('6') => Some(AppCommand::FolderOpenShortcut(6)),
        KeyCode::Char('7') => Some(AppCommand::FolderOpenShortcut(7)),
        KeyCode::Char('8') => Some(AppCommand::FolderOpenShortcut(8)),
        KeyCode::Char('9') => Some(AppCommand::FolderOpenShortcut(9)),
        KeyCode::Char('0') => Some(AppCommand::FolderOpenShortcut(0)),
        KeyCode::Char('f' | 'F') => Some(AppCommand::Folders),
        KeyCode::Char('l' | 'L') => Some(AppCommand::Waiting),
        KeyCode::Char('z' | 'Z') => Some(AppCommand::Snoozed),
        KeyCode::Char('D') => Some(AppCommand::Done),
        KeyCode::Char('c') if screen == Screen::Queue(WorkflowView::ColdReview) => {
            Some(AppCommand::ContactAddSender)
        }
        KeyCode::Char('C') | KeyCode::Char('c') => Some(AppCommand::Contacts),
        KeyCode::Char('A') => Some(AppCommand::Accounts),
        KeyCode::Char('K') => Some(AppCommand::Calendars),
        KeyCode::Char('O') if screen != Screen::Reader => Some(AppCommand::OutgoingDrafts),
        KeyCode::Char('V') if screen != Screen::Reader => Some(AppCommand::SavedViews),
        KeyCode::Char('T') if screen != Screen::Reader => Some(AppCommand::Tags),
        KeyCode::Char('R') if screen == Screen::SearchResults => Some(AppCommand::SearchCreateRule),
        KeyCode::Char('R') if screen != Screen::Reader => Some(AppCommand::Rules),
        KeyCode::Char('P') => Some(AppCommand::Settings),
        KeyCode::Char('N') => Some(AppCommand::TaskStart),
        KeyCode::Char('n') if screen != Screen::Onboarding => Some(AppCommand::ComposeNew),
        KeyCode::Char('?') => Some(AppCommand::Help),
        KeyCode::Char('d') => Some(AppCommand::MarkDone),
        KeyCode::Char('u') => Some(AppCommand::Reopen),
        KeyCode::Char('w') => Some(AppCommand::MarkWaiting),
        KeyCode::Char('s') if screen == Screen::Onboarding => Some(AppCommand::OnboardingSkip),
        KeyCode::Char('s') => Some(AppCommand::SnoozeStart),
        KeyCode::Char('/') => Some(AppCommand::SearchStart),
        KeyCode::Char('a') => Some(AppCommand::MakeActionableOnce),
        KeyCode::Char('>') => Some(AppCommand::MoveToFyi),
        KeyCode::Char('<') => Some(AppCommand::MoveToAction),
        KeyCode::Char('M') => Some(AppCommand::PreviewSimilarFyi),
        KeyCode::Char('m') => Some(AppCommand::MessageMoveStart),
        KeyCode::Delete | KeyCode::Char('x') => Some(AppCommand::TrashMessage),
        KeyCode::Char('!') => Some(AppCommand::ReportMalicious),
        KeyCode::Char('e') if screen == Screen::Queue(WorkflowView::SpamQuarantine) => {
            Some(AppCommand::ExplainSpam)
        }
        KeyCode::Char('h') if screen == Screen::Queue(WorkflowView::SpamQuarantine) => {
            Some(AppCommand::RescueSpam)
        }
        KeyCode::Char('r') if screen == Screen::Queue(WorkflowView::SpamQuarantine) => {
            Some(AppCommand::RescueSpam)
        }
        KeyCode::Char('O') if screen == Screen::Reader => Some(AppCommand::RestrictedOpen),
        KeyCode::Char('y') if screen == Screen::Onboarding => Some(AppCommand::OnboardingAccept),
        KeyCode::Char('n') if screen == Screen::Onboarding => Some(AppCommand::OnboardingDismiss),
        KeyCode::Char('e') if screen == Screen::Onboarding => Some(AppCommand::OnboardingEdit),
        KeyCode::Char('S') if screen == Screen::SearchResults => Some(AppCommand::SearchSave),
        KeyCode::Char('X') if screen == Screen::Queue(WorkflowView::SpamQuarantine) => {
            Some(AppCommand::SpamDeleteNow)
        }
        KeyCode::Char('E') if screen == Screen::Queue(WorkflowView::SpamQuarantine) => {
            Some(AppCommand::SpamEmpty)
        }
        _ => None,
    }
}

fn open_default_browser(url: &str) -> io::Result<()> {
    let mut command = default_browser_command(url);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = command.spawn()?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

#[cfg(target_os = "windows")]
fn default_browser_command(url: &str) -> Command {
    let mut command = Command::new("explorer.exe");
    command.arg(url);
    command
}

#[cfg(target_os = "macos")]
fn default_browser_command(url: &str) -> Command {
    let mut command = Command::new("open");
    command.arg(url);
    command
}

#[cfg(all(unix, not(target_os = "macos")))]
fn default_browser_command(url: &str) -> Command {
    let mut command = Command::new("xdg-open");
    command.arg(url);
    command
}

#[cfg(not(any(unix, target_os = "windows")))]
fn default_browser_command(_url: &str) -> Command {
    Command::new("unsupported-default-browser-platform")
}

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), DisableBracketedPaste, LeaveAlternateScreen);
    }
}

fn profile_from_arguments(arguments: &[OsString]) -> Result<PathBuf, String> {
    match arguments {
        [] => default_profile_directory(),
        [path] if !path.to_string_lossy().starts_with('-') => Ok(PathBuf::from(path)),
        [flag, path] if flag == "--profile" => Ok(PathBuf::from(path)),
        _ => Err("usage: lizard-mail-tui [--profile <directory>] [profile-directory]".into()),
    }
}

fn default_profile_directory() -> Result<PathBuf, String> {
    #[cfg(target_os = "windows")]
    if let Some(base) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
        if base.is_absolute() {
            // Preserve the existing profile location across the product rename.
            return Ok(base.join("Lizard Mail"));
        }
    }

    #[cfg(target_os = "macos")]
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        if home.is_absolute() {
            return Ok(home.join("Library/Application Support/Lizard Mail"));
        }
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        if let Some(base) = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from) {
            if base.is_absolute() {
                return Ok(base.join("lizard-mail"));
            }
        }
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            if home.is_absolute() {
                return Ok(home.join(".local/share/lizard-mail"));
            }
        }
    }

    Err("could not determine the per-user data directory; use --profile <directory>".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_generation_box_follows_the_wrapped_hint() {
        let mut terminal = Terminal::new(ratatui::backend::TestBackend::new(42, 12)).unwrap();
        terminal
            .draw(|frame| lizard_mail_tui::ui::draw_openpgp_key_generation(frame, "x3qx"))
            .unwrap();
        let rows: Vec<String> = terminal
            .backend()
            .buffer()
            .content()
            .chunks(42)
            .map(|row| row.iter().map(|cell| cell.symbol()).collect())
            .collect();
        let box_row = rows
            .iter()
            .position(|row| row.contains("Type randomly"))
            .unwrap();
        assert!(rows[..box_row].iter().any(|row| row.contains("box below.")));
        assert!(rows[box_row + 1].contains("x3qx"));
    }

    #[test]
    fn explicit_profile_forms_remain_available() {
        let positional = profile_from_arguments(&[OsString::from("/tmp/lizard-portable")]);
        let flagged = profile_from_arguments(&[
            OsString::from("--profile"),
            OsString::from("/tmp/lizard-recovery"),
        ]);

        assert_eq!(positional.unwrap(), PathBuf::from("/tmp/lizard-portable"));
        assert_eq!(flagged.unwrap(), PathBuf::from("/tmp/lizard-recovery"));
    }

    #[test]
    fn bare_invocation_resolves_a_platform_profile() {
        let profile = profile_from_arguments(&[]).unwrap();

        assert!(profile.is_absolute());
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        assert!(profile.ends_with("lizard-mail"));
    }

    #[test]
    fn reader_keeps_message_navigation_separate_from_body_scrolling() {
        let key = |code| KeyEvent::new(code, KeyModifiers::NONE);

        assert!(matches!(
            command_for(Screen::Reader, key(KeyCode::Up)),
            Some(AppCommand::ReaderPrevious)
        ));
        assert!(matches!(
            command_for(Screen::Reader, key(KeyCode::Down)),
            Some(AppCommand::ReaderNext)
        ));
        assert!(matches!(
            command_for(Screen::Reader, key(KeyCode::Char('k'))),
            Some(AppCommand::ReaderScrollUp)
        ));
        assert!(matches!(
            command_for(Screen::Reader, key(KeyCode::Char('j'))),
            Some(AppCommand::ReaderScrollDown)
        ));
        assert!(matches!(
            command_for(Screen::Reader, key(KeyCode::PageDown)),
            Some(AppCommand::ReaderPageDown)
        ));
        assert!(matches!(
            command_for(Screen::Reader, key(KeyCode::Char('>'))),
            Some(AppCommand::MoveToFyi)
        ));
        assert!(matches!(
            command_for(Screen::Reader, key(KeyCode::Char('<'))),
            Some(AppCommand::MoveToAction)
        ));
        assert!(matches!(
            command_for(Screen::Reader, key(KeyCode::Char('r'))),
            Some(AppCommand::Reply)
        ));
        assert!(matches!(
            command_for(Screen::Reader, key(KeyCode::Char('R'))),
            Some(AppCommand::ReplyAll)
        ));
        assert!(matches!(
            command_for(Screen::Reader, key(KeyCode::Char('F'))),
            Some(AppCommand::Forward)
        ));
        assert!(matches!(
            command_for(Screen::Reader, key(KeyCode::Char('t'))),
            Some(AppCommand::ShowAttachments)
        ));
        assert!(matches!(
            command_for(Screen::Reader, key(KeyCode::Char('V'))),
            Some(AppCommand::ShowRawMessage)
        ));
        assert!(matches!(
            command_for(Screen::Reader, key(KeyCode::Char('v'))),
            Some(AppCommand::CalendarEventFromMessage)
        ));
    }

    #[test]
    fn compose_has_explicit_save_and_send_shortcuts() {
        assert!(matches!(
            command_for(
                Screen::Compose,
                KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL)
            ),
            Some(AppCommand::ComposeSave)
        ));
        assert!(matches!(
            command_for(
                Screen::Compose,
                KeyEvent::new(KeyCode::Char('d'), KeyModifiers::CONTROL)
            ),
            Some(AppCommand::ComposeSend)
        ));
        assert!(matches!(
            command_for(
                Screen::Compose,
                KeyEvent::new(KeyCode::Char('a'), KeyModifiers::CONTROL)
            ),
            Some(AppCommand::ComposeAttachments)
        ));
        assert!(matches!(
            command_for(
                Screen::Compose,
                KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)
            ),
            Some(AppCommand::Back)
        ));
    }

    #[test]
    fn compose_review_and_calendar_have_explicit_commands() {
        assert!(matches!(
            command_for(
                Screen::ComposeReview,
                KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)
            ),
            Some(AppCommand::ComposeConfirmSend)
        ));
        assert!(matches!(
            command_for(
                Screen::Queue(WorkflowView::WarmAction),
                KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE)
            ),
            Some(AppCommand::ComposeNew)
        ));
        assert!(matches!(
            command_for(
                Screen::Queue(WorkflowView::WarmAction),
                KeyEvent::new(KeyCode::Char('K'), KeyModifiers::NONE)
            ),
            Some(AppCommand::Calendars)
        ));
    }

    #[test]
    fn numbered_inbox_shortcuts_follow_the_visible_workflow_order() {
        let key = |character| KeyEvent::new(KeyCode::Char(character), KeyModifiers::NONE);

        assert!(matches!(
            command_for(Screen::Queue(WorkflowView::WarmAction), key('1')),
            Some(AppCommand::WarmAction)
        ));
        assert!(matches!(
            command_for(Screen::Queue(WorkflowView::WarmAction), key('2')),
            Some(AppCommand::WarmFyi)
        ));
        assert!(matches!(
            command_for(Screen::Queue(WorkflowView::WarmAction), key('3')),
            Some(AppCommand::Cold)
        ));
        assert!(matches!(
            command_for(Screen::Queue(WorkflowView::WarmAction), key('4')),
            Some(AppCommand::Spam)
        ));
        assert!(matches!(
            command_for(Screen::Queue(WorkflowView::WarmAction), key('f')),
            Some(AppCommand::Folders)
        ));
        assert!(matches!(
            command_for(Screen::Queue(WorkflowView::WarmAction), key('u')),
            Some(AppCommand::Reopen)
        ));
    }

    #[test]
    fn folder_binding_is_an_explicit_two_key_operation() {
        let key = |character| KeyEvent::new(KeyCode::Char(character), KeyModifiers::NONE);

        assert!(matches!(
            command_for(Screen::Folders, key('b')),
            Some(AppCommand::FolderBeginBind)
        ));
        assert!(matches!(
            command_for(Screen::FolderBind, key('7')),
            Some(AppCommand::FolderBind(7))
        ));
        assert!(matches!(
            command_for(Screen::Folders, key('7')),
            Some(AppCommand::FolderOpenShortcut(7))
        ));
        assert!(matches!(
            command_for(Screen::Folders, key('r')),
            Some(AppCommand::FolderRename)
        ));
    }

    #[test]
    fn slash_opens_search_without_displacing_snooze() {
        let key = |character| KeyEvent::new(KeyCode::Char(character), KeyModifiers::NONE);
        assert!(matches!(
            command_for(Screen::Queue(WorkflowView::WarmAction), key('/')),
            Some(AppCommand::SearchStart)
        ));
        assert!(matches!(
            command_for(Screen::Queue(WorkflowView::WarmAction), key('s')),
            Some(AppCommand::SnoozeStart)
        ));
        assert!(matches!(
            command_for(
                Screen::SearchInput,
                KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)
            ),
            Some(AppCommand::SearchSubmit)
        ));
    }

    #[test]
    fn reader_reserves_tab_and_enter_for_trusted_link_navigation() {
        let key = |code| KeyEvent::new(code, KeyModifiers::NONE);
        assert!(matches!(
            command_for(Screen::Reader, key(KeyCode::Tab)),
            Some(AppCommand::ReaderNextLink)
        ));
        assert!(matches!(
            command_for(Screen::Reader, key(KeyCode::BackTab)),
            Some(AppCommand::ReaderPreviousLink)
        ));
        assert!(matches!(
            command_for(Screen::Reader, key(KeyCode::Enter)),
            Some(AppCommand::ReaderOpenLink)
        ));
    }

    #[test]
    fn tab_cycles_warm_presentations_only_on_warm_collections_and_folders() {
        let tab = KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE);
        assert!(matches!(
            command_for(Screen::Queue(WorkflowView::WarmAction), tab),
            Some(AppCommand::ToggleWarmListMode)
        ));
        assert!(matches!(
            command_for(Screen::Queue(WorkflowView::WarmFyi), tab),
            Some(AppCommand::ToggleWarmListMode)
        ));
        assert!(matches!(
            command_for(Screen::FolderMessages, tab),
            Some(AppCommand::ToggleWarmListMode)
        ));
        assert!(command_for(Screen::Queue(WorkflowView::ColdReview), tab).is_none());
        assert!(command_for(Screen::Queue(WorkflowView::SpamQuarantine), tab).is_none());
    }

    #[test]
    fn search_results_reserve_r_for_rule_creation() {
        let key = KeyEvent::new(KeyCode::Char('R'), KeyModifiers::SHIFT);
        assert!(matches!(
            command_for(Screen::SearchResults, key),
            Some(AppCommand::SearchCreateRule)
        ));
        assert!(matches!(
            command_for(Screen::Queue(WorkflowView::WarmAction), key),
            Some(AppCommand::Rules)
        ));
    }

    #[test]
    fn tasks_can_be_started_from_folder_messages() {
        let key = KeyEvent::new(KeyCode::Char('N'), KeyModifiers::SHIFT);
        assert!(matches!(
            command_for(Screen::FolderMessages, key),
            Some(AppCommand::TaskStart)
        ));
    }

    #[test]
    fn triage_shortcuts_match_cold_spam_and_folder_workflows() {
        let key = |character| KeyEvent::new(KeyCode::Char(character), KeyModifiers::NONE);
        assert!(matches!(
            command_for(Screen::Queue(WorkflowView::ColdReview), key('c')),
            Some(AppCommand::ContactAddSender)
        ));
        assert!(matches!(
            command_for(Screen::Queue(WorkflowView::ColdReview), key('!')),
            Some(AppCommand::ReportMalicious)
        ));
        assert!(matches!(
            command_for(Screen::Queue(WorkflowView::SpamQuarantine), key('r')),
            Some(AppCommand::RescueSpam)
        ));
        assert!(matches!(
            command_for(Screen::Queue(WorkflowView::SpamQuarantine), key('e')),
            Some(AppCommand::ExplainSpam)
        ));
        assert!(matches!(
            command_for(Screen::Reader, key('m')),
            Some(AppCommand::MessageMoveStart)
        ));
        assert!(matches!(
            command_for(
                Screen::Reader,
                KeyEvent::new(KeyCode::Delete, KeyModifiers::NONE)
            ),
            Some(AppCommand::TrashMessage)
        ));
    }

    #[test]
    fn management_shortcuts_and_emacs_navigation_are_reachable() {
        let key = |character| KeyEvent::new(KeyCode::Char(character), KeyModifiers::NONE);
        let queue = Screen::Queue(WorkflowView::WarmAction);
        assert!(matches!(
            command_for(queue, key('O')),
            Some(AppCommand::OutgoingDrafts)
        ));
        assert!(matches!(
            command_for(queue, key('V')),
            Some(AppCommand::SavedViews)
        ));
        assert!(matches!(
            command_for(queue, key('T')),
            Some(AppCommand::Tags)
        ));
        assert!(matches!(
            command_for(queue, key('R')),
            Some(AppCommand::Rules)
        ));
        assert!(matches!(
            command_for(queue, key('P')),
            Some(AppCommand::Settings)
        ));
        assert!(matches!(
            command_for_with_preset(
                Screen::Tags,
                KeyEvent::new(KeyCode::Char('n'), KeyModifiers::CONTROL),
                KeybindingPreset::Emacs,
            ),
            Some(AppCommand::Next)
        ));
    }
}
