//! Pick a Keychain identity only on explicit request. No private key reaches the UI.
use crate::config;
use crate::platform::keychain::{self, Certificate};
use crate::ui::{theme::theme, widgets};
use egui::{Context, RichText};
use std::sync::mpsc;

pub struct Picker {
    server: String,
    selected: Option<String>,
    pending: mpsc::Receiver<Result<Vec<Certificate>, String>>,
    choices: Option<Vec<Certificate>>,
    error: Option<String>,
}

impl Picker {
    pub fn open(ctx: &Context, server: String) -> Self {
        let (tx, pending) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(keychain::certificates());
            ctx.request_repaint();
        });
        let saved = config::client_certificate(&server);
        let error = saved.as_ref().err().map(|e| e.to_string());
        Self {
            server,
            selected: saved.unwrap_or_default(),
            pending,
            choices: None,
            error,
        }
    }

    /// Returns true on save or cancellation, including Escape.
    pub fn show(&mut self, ctx: &Context) -> bool {
        if self.choices.is_none() {
            let result = match self.pending.try_recv() {
                Ok(result) => Some(result),
                Err(mpsc::TryRecvError::Disconnected) => {
                    Some(Err("Keychain search stopped".into()))
                }
                Err(mpsc::TryRecvError::Empty) => None,
            };
            if let Some(result) = result {
                self.choices = Some(result.unwrap_or_else(|error| {
                    self.error = Some(error);
                    Vec::new()
                }));
            }
        }
        let frame = egui::Frame::window(&ctx.global_style())
            .fill(theme().bg)
            .inner_margin(16);
        let modal = egui::Modal::new(egui::Id::unique("client-certificate"))
            .frame(frame)
            .show(ctx, |ui| self.contents(ui));
        modal.inner || modal.should_close()
    }

    fn contents(&mut self, ui: &mut egui::Ui) -> bool {
        let t = theme();
        ui.set_width(400.0);
        ui.label(
            RichText::new("Client certificate")
                .size(t.title())
                .color(t.text_strong),
        );
        ui.label(RichText::new(&self.server).color(t.text_muted));
        ui.add_space(8.0);
        ui.radio_value(&mut self.selected, None, "No Keychain certificate");
        if let Some(choices) = &self.choices {
            if choices.is_empty() && self.error.is_none() {
                ui.label("No identities found. Import a client certificate and its private key in Keychain Access.");
            }
            egui::ScrollArea::vertical()
                .max_height(150.0)
                .show(ui, |ui| {
                    for choice in choices {
                        let label = format!("{}  ·  {}", choice.name, &choice.fingerprint[..12]);
                        ui.radio_value(&mut self.selected, Some(choice.fingerprint.clone()), label)
                            .on_hover_text(format!("SHA-256\n{}", choice.fingerprint));
                    }
                });
        } else {
            ui.spinner();
        }
        let available = self.selected.as_ref().is_none_or(|selected| {
            self.choices
                .as_ref()
                .is_some_and(|list| list.iter().any(|c| &c.fingerprint == selected))
        });
        if let Some(error) = &self.error {
            widgets::error_line(ui, error);
        } else if self.choices.is_some() && !available {
            ui.label(RichText::new("The saved certificate is unavailable.").color(t.warning));
        }
        ui.add_space(12.0);
        let mut close = false;
        ui.horizontal(|ui| {
            close = widgets::button(ui, "Cancel", false, true).clicked();
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if widgets::button(ui, "Save", true, available).clicked() {
                    match config::set_client_certificate(&self.server, self.selected.as_deref()) {
                        Ok(()) => close = true,
                        Err(e) => self.error = Some(format!("Could not save selection: {e}")),
                    }
                }
            });
        });
        close
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picker_saves_only_an_explicit_choice_and_can_remove_it() {
        config::with_test_config(|_| {
            let server = "https://vault.example";
            let ctx = Context::default();
            let fingerprint = "AB".repeat(32);
            let mut picker = Picker {
                server: server.into(),
                selected: None,
                pending: mpsc::channel().1,
                choices: Some(vec![Certificate {
                    name: "Test identity".into(),
                    fingerprint: fingerprint.clone(),
                }]),
                error: None,
            };
            let mut frame = |events| {
                let mut close = false;
                let mut output = ctx.run_ui(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            widgets::WINDOW_SIZE,
                        )),
                        events,
                        ..Default::default()
                    },
                    |ui| close = picker.show(ui.ctx()),
                );
                output.textures_delta.clear();
                (close, output.shapes)
            };
            let mut click = |label: &str| {
                frame(vec![]);
                let (_, shapes) = frame(vec![]);
                let pos = shapes
                    .iter()
                    .find_map(|s| match &s.shape {
                        egui::Shape::Text(text) if text.galley.job.text.starts_with(label) => {
                            Some(text.pos + text.galley.size() / 2.0)
                        }
                        _ => None,
                    })
                    .expect("visible control");
                frame(vec![egui::Event::PointerMoved(pos)]);
                let button = |pressed| egui::Event::PointerButton {
                    pos,
                    pressed,
                    button: egui::PointerButton::Primary,
                    modifiers: egui::Modifiers::NONE,
                };
                frame(vec![button(true)]);
                frame(vec![button(false)]).0
            };
            assert!(!click("Test identity"));
            assert!(config::client_certificate(server).unwrap().is_none());
            assert!(click("Save"));
            assert_eq!(
                config::client_certificate(server).unwrap(),
                Some(fingerprint)
            );
            assert!(!click("No Keychain certificate"));
            assert!(click("Save"));
            assert!(config::client_certificate(server).unwrap().is_none());
        });
    }
}
