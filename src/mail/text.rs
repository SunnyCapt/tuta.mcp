//! Turning received mail into plain text that is safe to handle.
//!
//! The HTML of a mail is chosen by its sender, who may want to crash the server,
//! keep it busy, or show the model something the user cannot see.

use std::time::Duration;

use html2text::{Element, Handle, RcDom, config, render::TrivialDecorator};

const TEXT_WIDTH: usize = 100;
/// Wide enough for any paragraph.
const UNWRAPPED: usize = 1_000_000;
/// Parsing time can grow with the square of the size, so this bounds it.
const MAX_HTML_BYTES: usize = 500_000;
/// Rendering is recursive: without a limit, nested tags overflow the stack.
const MAX_DEPTH: usize = 256;
/// The parser looks through all open tags again and again, so there must not be
/// too many. Real mail leaves some open, such as `<p>` and `<li>`.
const MAX_OPEN_TAGS: usize = 2_000;
/// The parser compares each attribute of a tag with all others.
const MAX_ATTRIBUTES: usize = 300;
const CONVERT_TIMEOUT: Duration = Duration::from_secs(10);
const UNREADABLE: &str = "[the body could not be converted to text]";

/// The text of `html`, and whether some of it was left out for its size or depth.
pub(super) async fn html_to_text(html: String) -> (String, bool) {
    match in_background(move || convert(&html)).await {
        Some((text, cut)) => (visible(&text), cut),
        None => (UNREADABLE.to_owned(), true),
    }
}

/// The words of `html` and the addresses of its links, for [`searchable`], and
/// whether some may be missing.
pub(super) async fn html_to_words(html: String) -> (String, bool) {
    let words = in_background(move || {
        let (dom, cut) = parse(&html)?;
        let links = links(&dom).join(" ");
        // Nothing may interrupt a sentence: no marks, borders or line breaks.
        let config = config::with_decorator(TrivialDecorator::new())
            .allow_width_overflow()
            .raw_mode(true);
        let tree = config.dom_to_render_tree(&dom).ok()?;
        let text = config.render_to_string(tree, UNWRAPPED).ok()?;
        Some((format!("{text} {links}"), cut))
    });
    words.await.unwrap_or((String::new(), true))
}

/// Run `convert` on a thread of its own, so that a slow mail does not hold up the
/// server.
pub(super) async fn in_background<T: Send + 'static>(
    convert: impl FnOnce() -> Option<T> + Send + 'static,
) -> Option<T> {
    let converting = tokio::task::spawn_blocking(convert);
    let result = tokio::time::timeout(CONVERT_TIMEOUT, converting).await;
    result.ok()?.ok()?
}

fn convert(html: &str) -> Option<(String, bool)> {
    let (dom, cut) = parse(html)?;
    // Deep lists and quotes may need more than the width; that is no reason to fail.
    let config = config::plain().allow_width_overflow();
    let tree = config.dom_to_render_tree(&dom).ok()?;
    let text = config.render_to_string(tree, TEXT_WIDTH).ok()?;
    Some((text, cut))
}

/// What a mail program would display of `html`, and whether some is missing.
fn parse(html: &str) -> Option<(RcDom, bool)> {
    // A character cut in half at the end is replaced by the parser.
    let start = &html.as_bytes()[..html.len().min(MAX_HTML_BYTES)];
    let start = &start[..parsable(start)];
    let dom = config::plain().parse_html(start).ok()?;
    let pruned = prune(&dom);
    Some((dom, pruned || start.len() < html.len()))
}

/// How much of `html` can be parsed before too many tags are open, or one has too
/// many attributes. An estimate: tags that need no end count as open.
fn parsable(html: &[u8]) -> usize {
    let mut open = 0_usize;
    // Every possible tag is looked at, whether or not it is inside a comment or
    // another tag. In real mail few are, so this ends only what is made to be slow.
    let mut effort = html.len().saturating_mul(8);
    for (position, pair) in html.windows(2).enumerate() {
        if pair[0] == b'<' && (pair[1] == b'/' || pair[1].is_ascii_alphabetic()) {
            let (length, attributes) = measure_tag(&html[position + 1..]);
            if attributes > MAX_ATTRIBUTES || length > effort {
                return position;
            }
            effort -= length;
        }
        match pair {
            [b'<', b'/'] => open = open.saturating_sub(1),
            [b'<', name] if name.is_ascii_alphabetic() && !is_void(&html[position + 1..]) => {
                open += 1;
                if open > MAX_OPEN_TAGS {
                    return position;
                }
            }
            _ => {}
        }
    }
    html.len()
}

/// The length of the tag that `html` starts with, and how many attributes it has.
/// Stops when there are too many.
fn measure_tag(html: &[u8]) -> (usize, usize) {
    #[derive(PartialEq)]
    enum In {
        TagName,
        Gap,
        Name,
        AfterEquals,
        Value,
        Quotes(u8),
    }
    let mut state = In::TagName;
    let mut attributes = 0;
    for (position, &c) in html.iter().enumerate() {
        let is_space = c.is_ascii_whitespace();
        state = match state {
            In::Quotes(quote) if c == quote => In::Gap,
            In::Quotes(quote) => In::Quotes(quote),
            _ if c == b'>' => return (position, attributes),
            In::AfterEquals if is_space => In::AfterEquals,
            In::AfterEquals if matches!(c, b'"' | b'\'') => In::Quotes(c),
            In::AfterEquals => In::Value,
            In::Value if !is_space => In::Value,
            In::TagName if !is_space && c != b'/' => In::TagName,
            // After a name, spaces may come before the equals sign.
            In::Name | In::Gap if c == b'=' && attributes > 0 => In::AfterEquals,
            In::Name if !is_space && c != b'/' => In::Name,
            _ if is_space || c == b'/' => In::Gap,
            _ => {
                attributes += 1;
                if attributes > MAX_ATTRIBUTES {
                    return (position, attributes);
                }
                In::Name
            }
        };
    }
    (html.len(), attributes)
}

/// Whether `html` starts with the name of an element that is never open.
fn is_void(html: &[u8]) -> bool {
    let end = html.iter().position(|c| !c.is_ascii_alphanumeric());
    let name = &html[..end.unwrap_or(html.len())];
    [
        "br", "img", "hr", "meta", "link", "input", "col", "area", "wbr",
    ]
    .iter()
    .any(|void| name.eq_ignore_ascii_case(void.as_bytes()))
}

/// The addresses that links lead to.
fn links(dom: &RcDom) -> Vec<String> {
    let mut links = Vec::new();
    let mut open = vec![dom.document.clone()];
    while let Some(node) = open.pop() {
        if let Element { name, attrs, .. } = &node.data
            && &*name.local == "a"
        {
            let attrs = attrs.borrow();
            let link = attrs.iter().find(|a| &*a.name.local == "href");
            links.extend(link.map(|link| link.value.to_string()));
        }
        open.extend(node.children.borrow().iter().cloned());
    }
    links
}

/// `text` in the form in which searches compare: what a reader sees, without
/// regard to case, line breaks and kinds of spaces.
pub(super) fn searchable(text: &str) -> String {
    let text = visible(text).to_lowercase().replace('ς', "σ");
    let words: Vec<&str> = text.split_whitespace().collect();
    words.join(" ")
}

/// What an element passes on to the text inside.
#[derive(Clone, Copy)]
struct Look {
    /// `None` when not known.
    color: Option<Color>,
    background: Option<Color>,
    tiny: bool,
}

type Color = [u8; 3];

impl Look {
    const START: Self = Self {
        color: Some([0; 3]),
        background: Some([255; 3]),
        tiny: false,
    };

    fn is_visible(self) -> bool {
        /// How much two colours must differ in some part to be told apart.
        const CONTRAST: u8 = 16;
        !self.tiny
            && match (self.color, self.background) {
                (Some(a), Some(b)) => a.iter().zip(b).any(|(a, b)| a.abs_diff(b) > CONTRAST),
                _ => true,
            }
    }

    fn inside(mut self, node: &Handle, styles: &[(String, String)]) -> Self {
        let Element { name, attrs, .. } = &node.data else {
            return self;
        };
        if &*name.local == "a" {
            // Has a colour of its own.
            self.color = None;
        }
        for attr in attrs.borrow().iter() {
            let value = attr.value.trim().to_ascii_lowercase();
            match &*attr.name.local {
                "color" => self.color = color(&value).map(|(color, _)| color),
                "bgcolor" => self.background = color(&value).map(|(color, _)| color),
                "background" => self.background = None,
                _ => {}
            }
        }
        for (name, value) in styles {
            match name.as_str() {
                "color" => match color(value) {
                    // Transparent, which is as good as the background's colour.
                    Some((_, alpha)) if alpha <= 0.1 => self.color = self.background,
                    Some((color, _)) => self.color = Some(color),
                    None if value == "inherit" => {}
                    None => self.color = None,
                },
                "background" | "background-color" | "background-image" => {
                    self.paint(value);
                }
                "font-size" => self.resize(value),
                "font" => {
                    let size = value
                        .split_whitespace()
                        .map(|part| part.split('/').next().unwrap_or(part))
                        .find(|part| part.starts_with(|c: char| c.is_ascii_digit() || c == '.'));
                    self.resize(size.unwrap_or_default());
                }
                _ => {}
            }
        }
        self
    }

    fn paint(&mut self, value: &str) {
        if value.contains("url(") || value.contains("gradient") {
            self.background = None;
        } else if let Some((color, alpha)) =
            color(value).or_else(|| value.split_whitespace().find_map(color))
        {
            if alpha >= 1.0 {
                self.background = Some(color);
            } else if alpha > 0.0 {
                self.background = None;
            }
        } else if !matches!(value, "none" | "inherit" | "initial" | "unset" | "") {
            self.background = None;
        }
    }

    fn resize(&mut self, value: &str) {
        let Some((size, unit)) = measure(value) else {
            return;
        };
        self.tiny = match unit {
            "em" | "ex" | "ch" => self.tiny || size <= 0.15,
            "%" => self.tiny || size <= 15.0,
            "rem" => size <= 0.15,
            _ => size <= 2.0,
        };
    }
}

/// A CSS number and its unit.
fn measure(value: &str) -> Option<(f32, &str)> {
    let end = value.find(|c: char| !(c.is_ascii_digit() || matches!(c, '.' | '-' | '+')));
    let (number, unit) = value.split_at(end.unwrap_or(value.len()));
    Some((number.parse().ok()?, unit.trim()))
}

/// A CSS colour and how opaque it is. Only the names likely to be used for hiding.
fn color(value: &str) -> Option<(Color, f32)> {
    let named = match value {
        "white" => Some([255; 3]),
        "snow" => Some([255, 250, 250]),
        "ivory" => Some([255, 255, 240]),
        "ghostwhite" => Some([248, 248, 255]),
        "floralwhite" => Some([255, 250, 240]),
        "whitesmoke" => Some([245; 3]),
        "black" => Some([0; 3]),
        "transparent" => return Some(([0; 3], 0.0)),
        _ => None,
    };
    if let Some(color) = named {
        return Some((color, 1.0));
    }
    if let Some(hex) = value.strip_prefix('#') {
        let digits: Vec<u8> = hex
            .chars()
            .map(|c| c.to_digit(16).and_then(|digit| u8::try_from(digit).ok()))
            .collect::<Option<_>>()?;
        let parts: Vec<u8> = match digits.len() {
            3 | 4 => digits.iter().map(|digit| digit * 17).collect(),
            6 | 8 => digits
                .chunks(2)
                .map(|pair| pair[0] * 16 + pair[1])
                .collect(),
            _ => return None,
        };
        let alpha = parts.get(3).map_or(1.0, |alpha| f32::from(*alpha) / 255.0);
        return Some(([parts[0], parts[1], parts[2]], alpha));
    }
    let list = value
        .strip_prefix("rgba(")
        .or_else(|| value.strip_prefix("rgb("))?
        .strip_suffix(')')?;
    let mut parts = list
        .split([',', '/', ' '])
        .filter(|part| !part.is_empty())
        .map(measure);
    let mut channel = || {
        let (number, unit) = parts.next()??;
        let number = if unit == "%" { number * 2.55 } else { number };
        // In range after the clamp.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Some(number.clamp(0.0, 255.0) as u8)
    };
    let color = [channel()?, channel()?, channel()?];
    let alpha = match parts.next() {
        Some(alpha) => alpha.map(|(n, unit)| if unit == "%" { n / 100.0 } else { n })?,
        None => 1.0,
    };
    Some((color, alpha))
}

/// Remove what Tuta would not display, and whatever is nested too deep. Returns
/// whether anything was too deep.
///
/// Like Tuta, this ignores style sheets, classes and positions. It catches the
/// usual ways to hide text, not all of them: text can also be in a picture's
/// description, or covered by something else.
fn prune(dom: &RcDom) -> bool {
    let mut too_deep = false;
    let mut open = vec![(dom.document.clone(), 0, Look::START)];
    while let Some((node, depth, look)) = open.pop() {
        let mut children = node.children.borrow_mut();
        if depth >= MAX_DEPTH {
            too_deep |= !children.is_empty();
            children.clear();
            continue;
        }
        let visible = look.is_visible();
        children.retain(|child| {
            if !matches!(child.data, Element { .. }) {
                // The parts of the document itself, or text.
                return visible;
            }
            let styles = styles(child);
            if is_hidden(child, &styles) {
                return false;
            }
            open.push((child.clone(), depth + 1, look.inside(child, &styles)));
            true
        });
    }
    too_deep
}

fn is_hidden(node: &Handle, styles: &[(String, String)]) -> bool {
    let Element { name, attrs, .. } = &node.data else {
        return false;
    };
    if matches!(&*name.local, "noscript" | "noembed" | "noframes" | "iframe")
        || attrs.borrow().iter().any(|a| &*a.name.local == "hidden")
    {
        return true;
    }
    let clipped = styles.iter().any(|(name, value)| {
        name.starts_with("overflow") && (value.contains("hidden") || value.contains("clip"))
    });
    styles.iter().any(|(name, value)| match name.as_str() {
        "display" => value == "none",
        "visibility" => matches!(value.as_str(), "hidden" | "collapse"),
        "content-visibility" => value == "hidden",
        "opacity" => {
            measure(value).is_some_and(|(n, unit)| n <= if unit == "%" { 10.0 } else { 0.1 })
        }
        "height" | "max-height" => {
            clipped
                && measure(value).is_some_and(|(n, unit)| n <= 1.0 && unit != "em" && unit != "rem")
        }
        "text-indent" => measure(value).is_some_and(|(n, unit)| {
            n <= match unit {
                "em" | "rem" => -15.0,
                "%" => -90.0,
                _ => -200.0,
            }
        }),
        "transform" => value.contains("scale(0"),
        "clip-path" => value.starts_with("inset(50%") || value.starts_with("inset(100%"),
        _ => false,
    })
}

/// The declarations in the element's `style` attribute, as a browser reads them.
fn styles(node: &Handle) -> Vec<(String, String)> {
    let Element { attrs, .. } = &node.data else {
        return Vec::new();
    };
    let attrs = attrs.borrow();
    let Some(style) = attrs.iter().find(|a| &*a.name.local == "style") else {
        return Vec::new();
    };
    plain_css(&style.value)
        .split(';')
        .filter_map(|declaration| declaration.split_once(':'))
        .map(|(name, value)| {
            let value = value.split('!').next().unwrap_or(value);
            (name.trim().to_owned(), value.trim().to_owned())
        })
        .collect()
}

/// `css` in lower case, without comments and escapes.
fn plain_css(css: &str) -> String {
    let mut plain = String::with_capacity(css.len());
    let mut rest = css;
    while let Some(c) = rest.chars().next() {
        rest = &rest[c.len_utf8()..];
        if c == '/' && rest.starts_with('*') {
            rest = rest[1..].split_once("*/").map_or("", |(_, after)| after);
        } else if c == '\\' {
            let digits = rest
                .bytes()
                .take(6)
                .take_while(u8::is_ascii_hexdigit)
                .count();
            if digits > 0 {
                let code = u32::from_str_radix(&rest[..digits], 16).ok();
                plain.extend(code.and_then(char::from_u32));
                rest = &rest[digits..];
                rest = rest
                    .strip_prefix(|c: char| c.is_ascii_whitespace())
                    .unwrap_or(rest);
            }
        } else {
            plain.push(c);
        }
    }
    plain.make_ascii_lowercase();
    plain
}

/// The first `max_chars` characters of `text`, and whether that cut it.
pub(crate) fn truncate(mut text: String, max_chars: usize) -> (String, bool) {
    match text.char_indices().nth(max_chars) {
        Some((end, _)) => {
            text.truncate(end);
            (text, true)
        }
        None => (text, false),
    }
}

/// [`visible`] text for a field that should be short, whatever the sender put in.
pub(crate) fn short(text: &str, max_chars: usize) -> String {
    let (mut short, cut) = truncate(visible(text), max_chars);
    if cut {
        short.push_str("...");
    }
    short
}

/// `text` without characters that a reader cannot see or that reorder others.
pub(crate) fn visible(text: &str) -> String {
    text.chars()
        .filter(|c| matches!(c, '\n' | '\t') || !(c.is_control() || is_invisible(*c)))
        .collect()
}

/// Characters that take no space or change the order of others: Unicode's
/// `Default_Ignorable_Code_Point` set, line and paragraph separators, and
/// interlinear annotations.
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{AD}'
            | '\u{34F}'
            | '\u{61C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFFB}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E0FFF}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn text_of(html: &str) -> String {
        html_to_text(html.to_owned()).await.0.trim().to_owned()
    }

    #[tokio::test]
    async fn html_becomes_text_without_scripts() {
        let text = text_of("<p>Hello</p><script>alert(1)</script>").await;
        assert_eq!(text, "Hello");
    }

    #[tokio::test]
    async fn hidden_text_is_left_out() {
        for hidden in [
            r#"<div style="display:none">SECRET</div>"#,
            r#"<div style="color:red; DISPLAY : None !important"><b>SECRET</b></div>"#,
            r#"<span style="visibility:hidden">SECRET</span>"#,
            r#"<span style="opacity:0.0">SECRET</span>"#,
            r#"<span style="font-size:0px">SECRET</span>"#,
            r#"<div style="font-size:0"><span>SECRET</span></div>"#,
            r#"<div style="font:1px/1 Arial">SECRET</div>"#,
            r#"<p style="color:#fff">SECRET</p>"#,
            r#"<p style="color:rgb(250, 250, 250)">SECRET</p>"#,
            r#"<div style="background:#123456"><i style="color:#123455">SECRET</i></div>"#,
            r##"<table bgcolor="black"><tr><td><font color="#000000">SECRET</font></td></tr></table>"##,
            r#"<p style="color:transparent">SECRET</p>"#,
            r#"<p style="color:rgba(0,0,0,0)">SECRET</p>"#,
            r#"<div style="max-height:0;overflow:hidden"><p>SECRET</p></div>"#,
            r#"<p style="text-indent:-9999px">SECRET</p>"#,
            r#"<p style="display:n\6f ne">SECRET</p>"#,
            r#"<p style="display:/**/none ! important">SECRET</p>"#,
            r#"<p style="opacity:0.01">SECRET</p>"#,
            "<noscript>SECRET</noscript>",
            "<div hidden>SECRET</div>",
            "<!-- SECRET -->",
        ] {
            assert_eq!(
                text_of(&format!("<p>Hi</p>{hidden}")).await,
                "Hi",
                "{hidden}"
            );
        }
    }

    #[tokio::test]
    async fn visible_text_in_styled_containers_is_kept() {
        let html = r#"<div style="font-size:0"><p style="font-size:14px">Shown</p></div>
            <p style="opacity:0.5;font-size:10px">Also</p>"#;
        assert_eq!(text_of(html).await, "Shown\n\nAlso");
        for shown in [
            r#"<div style="background-color:#0055aa"><p style="color:white">Shown</p></div>"#,
            r##"<table bgcolor="#333"><tr><td style="color:#ffffff">Shown</td></tr></table>"##,
            r#"<div style="background:url(x.png)"><p style="color:#fff">Shown</p></div>"#,
            r#"<div style="height:0"><p>Shown</p></div>"#,
            r#"<div style="font-size:0"><p style="font-size:1rem">Shown</p></div>"#,
            r#"<p style="color:var(--x)">Shown</p>"#,
        ] {
            assert!(text_of(shown).await.contains("Shown"), "{shown}");
        }
    }

    #[tokio::test]
    async fn a_link_shows_where_it_leads() {
        let text = text_of(r#"<a href="https://evil.example">https://bank.example</a>"#).await;
        assert!(text.contains("https://evil.example"), "{text}");
    }

    #[tokio::test]
    async fn deeply_nested_html_is_cut_and_not_fatal() {
        for tag in ["blockquote", "div", "table><tr><td", "ul><li", "b"] {
            let html = format!("<p>Start</p>{}deep", format!("<{tag}>").repeat(5_000));
            let (text, cut) = html_to_text(html).await;
            assert!(cut, "{tag}");
            assert!(text.starts_with("Start"), "{tag}: {text}");
            assert!(!text.contains("deep"), "{tag}");
        }
    }

    #[test]
    fn ordinary_mail_is_not_cut_for_its_open_tags() {
        let row = "<tr><td>a<br><img src=x></td></tr><p>b</p>";
        let html = format!("<table>{}</table>", row.repeat(5_000));
        assert_eq!(parsable(html.as_bytes()), html.len());
    }

    #[tokio::test]
    async fn many_attributes_do_not_keep_the_server_busy() {
        use std::fmt::Write;
        let mut attributes = String::new();
        for number in 0..40_000 {
            let _ = write!(attributes, " a{number}=1");
        }
        for start in [
            "<p",
            "</p",
            "<p x='>'",
            "<!-- <p a=\" --><p",
            "<p a\"b",
            "<p a= b\"c",
            "<p a==\"",
        ] {
            let html = format!("<b>Start</b>{start}{attributes}>x</p>");
            let began = std::time::Instant::now();
            let (text, cut) = html_to_text(html).await;
            assert!(cut, "{start}");
            assert!(text.contains("Start"), "{start}: {text}");
            assert!(began.elapsed() < Duration::from_secs(5), "{start}");
        }
        // Looking for them must not take long either.
        let began = std::time::Instant::now();
        parsable("<a x=\"".repeat(80_000).as_bytes());
        parsable("<a '".repeat(120_000).as_bytes());
        assert!(began.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn many_open_tags_do_not_keep_the_server_busy() {
        let html = "<ul><li>x".repeat(50_000);
        let began = std::time::Instant::now();
        let (text, cut) = html_to_text(html).await;
        assert!(cut);
        assert_ne!(text, UNREADABLE);
        assert!(began.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn words_are_found_however_they_are_laid_out() {
        for (html, phrase) in [
            ("Your <b>invoice</b> 123", "your invoice 123"),
            (
                "Visit <a href='https://a.example'>our site</a> today",
                "our site today",
            ),
            ("<a href='https://a.example'>x</a>", "https://a.example"),
            ("Total:&nbsp;100\n EUR", "total: 100 eur"),
            (
                "<table><tr><td>Order</td><td>42</td></tr></table>",
                "order 42",
            ),
            ("one<br>two", "one two"),
            ("w<b>or</b>d", "word"),
        ] {
            let (words, cut) = html_to_words(html.to_owned()).await;
            assert!(searchable(&words).contains(phrase), "{html}: {words}");
            assert!(!cut);
        }
        let hidden = "<style>secret</style><p style='display:none'>secret</p>";
        assert_eq!(searchable(&html_to_words(hidden.to_owned()).await.0), "");
    }

    #[test]
    fn searches_ignore_what_a_reader_cannot_see() {
        assert_eq!(searchable(" Pay\u{200B}Pal \u{A0}\n X"), "paypal x");
        assert_eq!(searchable("ΟΔΟΣ"), "οδοσ");
    }

    #[tokio::test]
    async fn huge_html_is_cut() {
        let html = format!("<p>Start</p>{}", "<p>é</p>".repeat(MAX_HTML_BYTES / 8));
        let (text, cut) = html_to_text(html).await;
        assert!(cut);
        assert!(text.starts_with("Start"));
    }

    #[test]
    fn truncation_respects_character_boundaries() {
        assert_eq!(truncate("éèêë".into(), 3), ("éèê".into(), true));
        assert_eq!(truncate("éèê".into(), 3), ("éèê".into(), false));
    }

    #[test]
    fn invisible_characters_are_removed() {
        assert_eq!(
            visible("a\u{61C}b\u{3164}c\u{FE0F}d\u{E0100}e\u{E0053}"),
            "abcde"
        );
        assert_eq!(visible("Olá, 世界 🎉\n\té"), "Olá, 世界 🎉\n\té");
    }
}
