use super::*;
use iced::widget::{column, rich_text, span};
use lizard_mail_backend::AddressComparison;

pub(super) const FONT: Font = Font {
    family: font::Family::Name("Atkinson Hyperlegible Mono"),
    ..Font::DEFAULT
};
pub(super) const SEMIBOLD: Font = Font {
    weight: font::Weight::Semibold,
    ..FONT
};

pub(super) fn load(app: &App, id: MessageId, address: String) -> Task<UiMessage> {
    let Some(backend) = app.backend.clone() else {
        return Task::none();
    };
    let Some(editor) = app.contact_editor.as_ref() else {
        return Task::none();
    };
    let request = editor.relationship.contact_id;
    let key = address.clone();
    Task::perform(
        async move {
            backend
                .contacts()
                .similar_addresses(address)
                .await
                .map_err(|e| e.to_string())
        },
        move |result| UiMessage::ContactSimilaritiesReady(id, request, key.clone(), result),
    )
}

fn difference<'a>(comparison: &'a AddressComparison, entered: bool) -> Element<'a, UiMessage> {
    let spans = comparison
        .alignment
        .iter()
        .map(move |column| {
            let same = column.entered == column.existing;
            let display = |character: Option<char>| {
                character.map_or("·".into(), |c| {
                    reader_links::display_destination(&c.to_string())
                })
            };
            let a = display(column.entered);
            let b = display(column.existing);
            let width = a.chars().count().max(b.chars().count());
            let selected = if entered { a } else { b };
            let padding = width - selected.chars().count();
            let label = format!("{selected}{}", " ".repeat(padding));
            let value = span(label)
                .font(if same { FONT } else { SEMIBOLD })
                .color(if same {
                    iced::color!(0x9BCBFF)
                } else {
                    iced::color!(0xFFD08A)
                })
                .underline(!same);
            if same {
                value
            } else {
                value.background(iced::color!(0x493625))
            }
        })
        .collect::<Vec<_>>();
    rich_text(spans)
        .size(13)
        .font(FONT)
        .wrapping(text::Wrapping::Glyph)
        .into()
}

fn matches<'a>(label: &'static str, values: &'a [AddressComparison]) -> Element<'a, UiMessage> {
    let mut content = column![text(label).size(15).color(Color::WHITE)].spacing(9);
    if values.is_empty() {
        content = content.push(text("No other addresses available").size(12).color(MUTED));
    }
    for value in values {
        content = content.push(
            container(
                column![
                    text(format!(
                        "{} character edit{}",
                        value.edits,
                        if value.edits == 1 { "" } else { "s" }
                    ))
                    .size(11)
                    .color(MUTED),
                    row![text("From").size(11).width(42), difference(value, true)].spacing(6),
                    row![
                        text("Existing").size(11).width(42),
                        difference(value, false)
                    ]
                    .spacing(6),
                ]
                .spacing(4),
            )
            .padding(9)
            .width(Length::Fill)
            .style(panel(LIST_BG, LINE)),
        );
    }
    container(content).width(Length::Fill).into()
}

pub(super) fn view(editor: &ContactEditor) -> Element<'_, UiMessage> {
    if editor.sender_address.is_none() {
        return Space::with_height(0).into();
    }
    let mut content = column![
        text("Compare similar addresses").size(17).color(Color::WHITE),
        text("Blue characters match. Amber underlined characters differ. · marks a missing character. These are spelling comparisons, not identity checks.")
            .size(12).color(MUTED),
    ].spacing(10);
    match &editor.comparisons {
        None => content = content.push(text("Finding similar addresses…").size(12)),
        Some(Err(error)) => {
            content = content.push(
                text(format!("Could not compare addresses. {error}"))
                    .size(12)
                    .color(FYI),
            )
        }
        Some(Ok(result)) => {
            content = content.push(
                row![
                    matches("Closest saved contacts", &result.contacts),
                    matches("Closest Blue inbox addresses", &result.blue),
                ]
                .spacing(14),
            )
        }
    }
    container(content)
        .padding(Padding {
            bottom: 18.0,
            ..Padding::ZERO
        })
        .width(Length::Fill)
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_address_font_faces_are_available_without_system_installation() {
        use iced::advanced::graphics::text::{font_system, to_attributes};
        let mut fonts = font_system().write().unwrap();
        for data in [
            include_bytes!("../assets/AtkinsonHyperlegibleMono-Regular.ttf").as_slice(),
            include_bytes!("../assets/AtkinsonHyperlegibleMono-SemiBold.ttf").as_slice(),
        ] {
            fonts.load_font(std::borrow::Cow::Borrowed(data));
        }
        for face in [FONT, SEMIBOLD] {
            let attributes = to_attributes(face);
            assert!(fonts.raw().db().faces().any(|f| attributes.matches(f)
                && f.weight == attributes.weight
                && f.families
                    .iter()
                    .any(|(name, _)| name == "Atkinson Hyperlegible Mono")));
        }
    }
}
