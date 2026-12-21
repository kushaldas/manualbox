//! Populate the GTK dialog before showing it.
use gtk::prelude::*;
use gtk::{ComboBoxText, Dialog, Label, Orientation, ResponseType};

fn label(text: &str) -> Label {
    let label = Label::new(Some(text));
    label.set_xalign(0.0);
    label.set_line_wrap(true);
    label.set_line_wrap_mode(gtk::pango::WrapMode::WordChar);
    label.set_max_width_chars(55);
    label
}

fn choice(row: &gtk::Box, name: &str, values: &[impl AsRef<str>]) -> ComboBoxText {
    let column = gtk::Box::new(Orientation::Vertical, 4);
    let combo = ComboBoxText::new();
    for value in values {
        combo.append_text(value.as_ref());
    }
    combo.set_active(Some(0));
    let caption = label(name);
    caption.set_mnemonic_widget(Some(&combo));
    column.add(&caption);
    column.add(&combo);
    row.pack_start(&column, true, true, 0);
    combo
}

pub(super) fn ask(input: &super::Dialog) -> Option<(usize, usize)> {
    gtk::init().ok()?;
    let dialog = Dialog::new();
    dialog.set_title("Allow file access?");
    dialog.set_icon_name(Some("manualbox"));
    dialog.set_position(gtk::WindowPosition::Center);
    dialog.set_default_size(560, 390);
    let body = dialog.content_area();
    body.set_spacing(12);
    body.set_border_width(16);
    let title = label("");
    title.set_markup(&format!(
        "<big><b>{}</b></big>",
        gtk::glib::markup_escape_text(&input.heading)
    ));
    body.add(&title);
    let scroll = gtk::ScrolledWindow::new(gtk::Adjustment::NONE, gtk::Adjustment::NONE);
    scroll.set_policy(gtk::PolicyType::Never, gtk::PolicyType::Automatic);
    let details = label(&input.details);
    details.set_yalign(0.0);
    scroll.add(&details);
    body.pack_start(&scroll, true, true, 0);
    let choices = gtk::Box::new(Orientation::Horizontal, 12);
    let duration = choice(&choices, "Duration", &input.durations);
    let scope = choice(&choices, "Scope for this process", &input.scopes);
    body.add(&choices);
    body.add(&label(&input.hint));
    let deny = dialog.add_button("Deny (Esc)", ResponseType::Cancel);
    dialog
        .add_button("Allow", ResponseType::Accept)
        .style_context()
        .add_class("suggested-action");
    deny.grab_focus();
    dialog.show_all();
    if dialog.run() != ResponseType::Accept {
        return None;
    }
    Some((duration.active()? as usize, scope.active()? as usize))
}
