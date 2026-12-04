use super::{
    message_button, nav_button, reader_control_font, Background, Color, ContactId, Element, Length,
    Padding, UiMessage, MUTED,
};
use chrono::{Local, TimeZone};
use iced::{
    alignment, border,
    widget::{button, column, container, row, scrollable, text, Row},
};

const ROW_PADDING: u16 = 8;
const CELL_PADDING: u16 = 6;
const COUNT_PADDING: u16 = 8;
const MIN_UNREAD_WIDTH: f32 = 58.0;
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
    pub last_message: i64,
}

impl SenderRow {
    pub fn open(&self) -> UiMessage {
        match &self.sender {
            Sender::Contact(id) => UiMessage::OpenPerson(*id),
            Sender::Address(address) => UiMessage::OpenBlueAddress(address.clone()),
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
        let max_unread = self.rows.iter().map(|row| row.unread).max().unwrap_or(0);
        let count_width = max_unread.to_string().len() as f32 * 8.0;
        let unread_width =
            MIN_UNREAD_WIDTH.max(count_width + f32::from(2 * (COUNT_PADDING + CELL_PADDING)));
        let headers = columns(
            self.header(
                Column::Unread,
                "Unread",
                accent,
                alignment::Horizontal::Center,
            ),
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
            unread_width,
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
                unread_badge(sender.unread),
                text(&sender.name)
                    .size(13)
                    .shaping(text::Shaping::Advanced)
                    .wrapping(text::Wrapping::Glyph)
                    .color(if sender.unread == 0 {
                        MUTED
                    } else {
                        Color::WHITE
                    })
                    .into(),
                text(date).size(12).color(MUTED).into(),
                unread_width,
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
        let compact = column == Column::Unread;
        let title = if active {
            let arrow = if self.ascending { '↑' } else { '↓' };
            let space = if compact { '\u{2009}' } else { ' ' };
            format!("{label}{space}{arrow}")
        } else {
            label.to_owned()
        };
        button(
            text(title)
                .size(if compact { 11 } else { 12 })
                .shaping(text::Shaping::Advanced)
                .wrapping(text::Wrapping::None)
                .width(Length::Fill)
                .align_x(alignment),
        )
        .width(Length::Fill)
        .padding([5, if compact { 4 } else { CELL_PADDING }])
        .style(nav_button(active, accent))
        .on_press(UiMessage::SortSenders(column))
        .into()
    }
}

fn unread_badge(count: u64) -> Element<'static, UiMessage> {
    let has_unread = count > 0;
    let badge = container(
        text(count)
            .size(12)
            .font(reader_control_font())
            .wrapping(text::Wrapping::None)
            .color(if has_unread { Color::WHITE } else { MUTED }),
    )
    .padding([2, COUNT_PADDING])
    .style(move |_| container::Style {
        background: has_unread.then_some(Background::Color(Color::from_rgba(
            MUTED.r, MUTED.g, MUTED.b, 0.10,
        ))),
        border: border::rounded(5),
        ..container::Style::default()
    });
    container(badge).center_x(Length::Fill).into()
}

fn columns<'a>(
    unread: Element<'a, UiMessage>,
    sender: Element<'a, UiMessage>,
    latest: Element<'a, UiMessage>,
    unread_width: f32,
    horizontal_padding: u16,
) -> Row<'a, UiMessage> {
    let padding = [0, horizontal_padding];
    row![
        container(unread)
            .width(Length::Fixed(unread_width))
            .padding(padding),
        container(sender).width(Length::Fill).padding(padding),
        container(latest)
            .width(Length::Fixed(104.0))
            .padding(padding),
    ]
    .spacing(2)
    .align_y(alignment::Vertical::Center)
    .width(Length::Fill)
}
