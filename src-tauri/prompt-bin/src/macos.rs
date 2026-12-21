//! AppKit runs entirely on the helper's main thread.
use objc2::{
    rc::{autoreleasepool, Retained},
    MainThreadOnly,
};
use objc2_app_kit::{
    NSAccessibility, NSAlert, NSAlertSecondButtonReturn, NSApplication,
    NSApplicationActivationPolicy, NSPopUpButton, NSScrollView, NSTextField, NSTextView, NSView,
};
use objc2_foundation::{MainThreadMarker, NSPoint, NSRect, NSSize, NSString};

fn frame(x: f64, y: f64, w: f64, h: f64) -> NSRect {
    NSRect::new(NSPoint::new(x, y), NSSize::new(w, h))
}

fn choice(
    mtm: MainThreadMarker,
    parent: &NSView,
    title: &str,
    y: f64,
    values: &[impl AsRef<str>],
) -> Retained<NSPopUpButton> {
    let title = NSString::from_str(title);
    let label = NSTextField::labelWithString(&title, mtm);
    label.setFrame(frame(0., y + 3., 140., 22.));
    parent.addSubview(&label);
    let menu = NSPopUpButton::initWithFrame_pullsDown(
        NSPopUpButton::alloc(mtm),
        frame(140., y, 335., 28.),
        false,
    );
    menu.setAccessibilityLabel(Some(&title));
    for value in values {
        menu.addItemWithTitle(&NSString::from_str(value.as_ref()));
    }
    menu.selectItemAtIndex(0);
    parent.addSubview(&menu);
    menu
}

pub(super) fn ask(input: &super::Dialog) -> Option<(usize, usize)> {
    let mtm = MainThreadMarker::new()?;
    autoreleasepool(|_| {
        let app = NSApplication::sharedApplication(mtm);
        app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
        let alert = NSAlert::new(mtm);
        alert.setMessageText(&NSString::from_str(&format!(
            "ManualBox — {}",
            input.heading
        )));
        alert.setInformativeText(&NSString::from_str(&input.hint));

        let body = NSView::initWithFrame(NSView::alloc(mtm), frame(0., 0., 475., 202.));
        let scroll =
            NSScrollView::initWithFrame(NSScrollView::alloc(mtm), frame(0., 74., 475., 128.));
        scroll.setHasVerticalScroller(true);
        let details = NSTextView::initWithFrame(NSTextView::alloc(mtm), frame(0., 0., 455., 128.));
        details.setRichText(false);
        details.setEditable(false);
        details.setHorizontallyResizable(false);
        details.setVerticallyResizable(true);
        details.setMaxSize(NSSize::new(455., f64::MAX));
        details.setString(&NSString::from_str(&input.details));
        scroll.setDocumentView(Some(&details));
        body.addSubview(&scroll);
        let duration = choice(mtm, &body, "Duration", 36., &input.durations);
        let scope = choice(mtm, &body, "Scope for this process", 0., &input.scopes);
        alert.setAccessoryView(Some(&body));
        let deny = alert.addButtonWithTitle(&NSString::from_str("Deny"));
        deny.setKeyEquivalent(&NSString::from_str("\u{1b}"));
        let allow = alert.addButtonWithTitle(&NSString::from_str("Allow"));
        allow.setKeyEquivalent(&NSString::from_str(""));
        // Also support pre-Sonoma systems where activate() is unavailable.
        #[allow(deprecated)]
        app.activateIgnoringOtherApps(true);
        if alert.runModal() != NSAlertSecondButtonReturn {
            return None;
        }
        Some((
            duration.indexOfSelectedItem().try_into().ok()?,
            scope.indexOfSelectedItem().try_into().ok()?,
        ))
    })
}
