//! Engine actor lifecycle tests that do not require a real `maint.exe`.

use maint_desk::backend::{EngineEvent, EngineHandle, WorkerConfig};
use std::time::Duration;

#[test]
fn actor_reports_missing_worker_and_shuts_down_cleanly() {
    let (event_sender, mut event_receiver) = iced::futures::channel::mpsc::unbounded();
    let missing_exe = std::env::temp_dir().join(format!(
        "maint-desk-definitely-missing-{}.exe",
        std::process::id()
    ));
    let config = WorkerConfig::new(missing_exe);
    let handle = EngineHandle::spawn_with_config(config, event_sender, Duration::from_millis(100));
    assert!(handle.is_ok(), "actor thread should spawn");
    let Ok(handle) = handle else {
        return;
    };

    let event = iced::futures::executor::block_on(event_receiver.recv());
    assert!(
        matches!(event, Ok(EngineEvent::Failed(_))),
        "missing worker should emit Failed, got {event:?}"
    );

    drop(handle);
}
