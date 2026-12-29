use super::{
    message_button, nav_button, Color, ContactId, Element, Length, Padding, UiMessage, MUTED,
};
use chrono::{Local, TimeZone};
use iced::{
    advanced::graphics::text::{font_system, to_attributes},
    alignment, font,
    widget::{button, column, container, row, scrollable, text, Row},
    Font,
};
use std::sync::OnceLock;

const ROW_PADDING: u16 = 6;
const CELL_PADDING: u16 = 4;
const DATE_WIDTH: f32 = 92.0;
const MIN_COUNT_WIDTH: f32 = 98.0;
const SCROLLBAR_WIDTH: f32 = 6.0;
const SCROLLBAR_SPACING: f32 = 4.0;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Column {
    Unread,
    Sender,
    LastMessage,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum Sender {
    Contact(ContactId),
    Address(String),
}

pub(super) struct SenderRow {
    pub sender: Sender,
    pub name: String,
    pub unread: u64,
    pub total: u64,
    pub last_message: i64,
}

impl SenderRow {
    pub fn open(&self) -> UiMessage {
        match &self.sender {
            Sender::Contact(id) => UiMessage::OpenPerson(*id),
            Sender::Address(address) => UiMessage::OpenSenderAddress(address.clone()),
        }
    }
}

pub(super) struct SenderTable {
    pub rows: Vec<SenderRow>,
    column: Column,
    ascending: bool,
}

impl Default for SenderTable {
    fn default() -> Self {
        Self {
            rows: Vec::new(),
            column: Column::LastMessage,
            ascending: false,
        }
    }
}

impl SenderTable {
    pub fn replace(&mut self, rows: Vec<SenderRow>, selected: usize) -> usize {
        let selected = self.rows.get(selected).map(|row| row.sender.clone());
        self.rows = rows;
        self.sort(selected)
    }

    pub fn select_column(&mut self, column: Column, selected: usize) -> usize {
        if self.column == column {
            self.ascending = !self.ascending;
        } else {
            self.column = column;
            self.ascending = column == Column::Sender;
        }
        let selected = self.rows.get(selected).map(|row| row.sender.clone());
        self.sort(selected)
    }

    fn sort(&mut self, selected: Option<Sender>) -> usize {
        let (column, ascending) = (self.column, self.ascending);
        self.rows.sort_by(|left, right| {
            let order = match column {
                Column::Unread => left.unread.cmp(&right.unread),
                Column::Sender => left.name.to_lowercase().cmp(&right.name.to_lowercase()),
                Column::LastMessage => left.last_message.cmp(&right.last_message),
            };
            let order = if ascending { order } else { order.reverse() };
            order
                .then_with(|| right.last_message.cmp(&left.last_message))
                .then_with(|| left.name.cmp(&right.name))
                .then_with(|| left.sender.cmp(&right.sender))
        });
        selected
            .and_then(|sender| self.rows.iter().position(|row| row.sender == sender))
            .unwrap_or(0)
    }

    pub fn view(
        &self,
        sender_label: &str,
        accent: Color,
        selected: usize,
    ) -> Element<'_, UiMessage> {
        let max_total = self.rows.iter().map(|row| row.total).max().unwrap_or(0);
        let digits_width = max_total.to_string().len() as f32 * 8.5;
        let count_width = MIN_COUNT_WIDTH.max(2.0 * digits_width + 24.0);
        let headers = columns(
            self.header(
                Column::Sender,
                sender_label,
                accent,
                alignment::Horizontal::Left,
            ),
            self.header(
                Column::LastMessage,
                "Last message",
                accent,
                alignment::Horizontal::Left,
            ),
            self.header(
                Column::Unread,
                "Unread",
                accent,
                alignment::Horizontal::Center,
            ),
            count_width,
            0,
        );
        let headers = container(headers).padding(Padding {
            left: f32::from(ROW_PADDING),
            right: f32::from(ROW_PADDING) + SCROLLBAR_WIDTH + SCROLLBAR_SPACING,
            ..Padding::ZERO
        });

        let mut rows = column![].spacing(4);
        for (index, sender) in self.rows.iter().enumerate() {
            let date = Local
                .timestamp_opt(sender.last_message, 0)
                .single()
                .map_or_else(
                    || "Unknown".into(),
                    |value| value.format("%b %-d, %Y").to_string(),
                );
            let cells = columns(
                text(&sender.name)
                    .font(if matches!(sender.sender, Sender::Address(_)) { super::address_review::FONT } else { Font::DEFAULT })
                    .size(12)
                    .shaping(text::Shaping::Advanced)
                    .wrapping(text::Wrapping::WordOrGlyph)
                    .color(if sender.unread == 0 {
                        MUTED
                    } else {
                        Color::WHITE
                    })
                    .into(),
                text(date).size(12).color(MUTED).into(),
                count_pair(sender.unread, sender.total),
                count_width,
                CELL_PADDING,
            );
            rows = rows.push(
                button(cells)
                    .padding([8, ROW_PADDING])
                    .width(Length::Fill)
                    .style(message_button(index == selected, accent))
                    .on_press(sender.open()),
            );
        }
        let scrollbar = scrollable::Scrollbar::new()
            .width(SCROLLBAR_WIDTH)
            .scroller_width(SCROLLBAR_WIDTH);
        let body = scrollable(container(rows).padding(Padding {
            right: SCROLLBAR_WIDTH + SCROLLBAR_SPACING,
            ..Padding::ZERO
        }))
        .direction(scrollable::Direction::Vertical(scrollbar))
        .height(Length::Fill);
        column![headers, body].spacing(5).into()
    }

    fn header(
        &self,
        column: Column,
        label: &str,
        accent: Color,
        alignment: alignment::Horizontal,
    ) -> Element<'static, UiMessage> {
        let active = self.column == column;
        let counts = column == Column::Unread;
        let mut title = label.to_owned();
        if active {
            let arrow = if self.ascending { '↑' } else { '↓' };
            title.push(' ');
            title.push(arrow);
        }
        if counts {
            title.push_str(" / total");
        }
        button(
            text(title)
                .size(if column == Column::Sender { 12 } else { 11 })
                .shaping(text::Shaping::Advanced)
                .wrapping(text::Wrapping::None)
                .width(Length::Fill)
                .align_x(alignment),
        )
        .width(Length::Fill)
        .padding([5, CELL_PADDING])
        .style(nav_button(active, accent))
        .on_press(UiMessage::SortSenders(column))
        .into()
    }
}

fn count_font() -> Font {
    static COUNT_FONT: OnceLock<Font> = OnceLock::new();
    *COUNT_FONT.get_or_init(|| {
        let family = "Noto Sans";
        let preferred = Font::with_name(family);
        let fallback = Font::with_name("DejaVu Sans");
        let Ok(mut fonts) = font_system().write() else {
            return fallback;
        };
        let database = fonts.raw().db();
        // Cosmic Text falls back by exact weight. Select a family for both counts.
        let has_both_faces = [font::Weight::Normal, font::Weight::Bold]
            .into_iter()
            .all(|weight| {
                let attributes = to_attributes(Font {
                    weight,
                    ..preferred
                });
                database.faces().any(|face| {
                    attributes.matches(face)
                        && face.weight == attributes.weight
                        && face.families.iter().any(|(name, _)| name == family)
                })
            });
        if has_both_faces {
            preferred
        } else {
            fallback
        }
    })
}

fn count_pair(unread: u64, total: u64) -> Element<'static, UiMessage> {
    let has_unread = unread > 0;
    let regular = count_font();
    row![
        text(unread)
            .size(12)
            .font(if has_unread {
                Font {
                    weight: font::Weight::Bold,
                    ..regular
                }
            } else {
                regular
            })
            .width(Length::Fill)
            .align_x(alignment::Horizontal::Right)
            .wrapping(text::Wrapping::None)
            .color(if has_unread { Color::WHITE } else { MUTED }),
        text("/").size(12).font(regular).color(MUTED),
        text(total)
            .size(12)
            .font(regular)
            .width(Length::Fill)
            .wrapping(text::Wrapping::None)
            .color(MUTED),
    ]
    .spacing(4)
    .align_y(alignment::Vertical::Center)
    .into()
}

fn columns<'a>(
    sender: Element<'a, UiMessage>,
    latest: Element<'a, UiMessage>,
    counts: Element<'a, UiMessage>,
    count_width: f32,
    horizontal_padding: u16,
) -> Row<'a, UiMessage> {
    let padding = [0, horizontal_padding];
    row![
        container(sender).width(Length::Fill).padding(padding),
        container(latest)
            .width(Length::Fixed(DATE_WIDTH))
            .padding(padding),
        container(counts)
            .width(Length::Fixed(count_width))
            .padding(padding),
    ]
    .spacing(2)
    .align_y(alignment::Vertical::Center)
    .width(Length::Fill)
}
