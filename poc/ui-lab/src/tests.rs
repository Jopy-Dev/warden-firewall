// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Everything that needs no window: shapes, layout in many sizes, input, and the names that a
//! screen reader gets.

use crate::access::{pack, unpack, Act};
use crate::app::{App, Column, Modifiers, APPS, OVERVIEW, VIEWS};
use crate::command::{program_menu, tray_menu, Command, Entry, Mode};
use crate::data::{Access, PROGRAMS, WALL};
use crate::drawings::{Drawings, Inks};
use crate::frame::{compose, LEAST};
use crate::gallery::Cache;
use crate::geometry::Rect;
use crate::input::{focused, Desk, Effect, Key};
use crate::path::Outline;
use crate::raster::{Paint, Picture};
use crate::scene::{Id, Kind, Ruler, Scene, Shape, Style, DESIGN_DPI};
use crate::shared::Shared;
use crate::theme::{Color, Palette, SystemColors};

/// Letters about as wide as those of the real font, at a given size of the screen.
struct Letters(i32);

impl Ruler for Letters {
    fn width(&self, text: &str, style: Style) -> i32 {
        let count = i32::try_from(text.chars().count()).unwrap_or(0);
        count * style.font().0 * self.0 * 11 / (20 * DESIGN_DPI)
    }
}

const SCALES: [i32; 5] = [96, 120, 144, 168, 192];
/// Sizes in pixels of the design: the smallest window, both widths where the layout changes, the
/// usual window, and a large one.
const SIZES: [(i32, i32); 7] = [
    LEAST,
    (1180, 520),
    (700, 560),
    (800, 550),
    (940, 640),
    (1180, 740),
    (1900, 1000),
];

fn scene(app: &App, size: (i32, i32), dpi: i32) -> Scene {
    let px = |value: i32| value * dpi / DESIGN_DPI;
    let palette = Palette::light();
    compose(app, (px(size.0), px(size.1)), dpi, &palette, &Letters(dpi))
}

fn plain() -> Scene {
    scene(&App::new(), (1180, 740), DESIGN_DPI)
}

fn desk<'a>(app: &'a mut App, scene: &'a Scene) -> Desk<'a> {
    Desk {
        app,
        scene,
        dpi: DESIGN_DPI,
    }
}

/// Presses keys one after the other, with a new layout after each.
fn type_keys(app: &mut App, keys: &[Key]) {
    for key in keys {
        let scene = scene(app, (1180, 740), DESIGN_DPI);
        desk(app, &scene).key(*key, Modifiers::default());
    }
}

const CONTROL: Modifiers = Modifiers {
    control: true,
    shift: false,
    alt: false,
};
const ALT: Modifiers = Modifiers {
    control: false,
    shift: false,
    alt: true,
};

fn alpha(picture: &Picture, x: usize, y: usize) -> u32 {
    picture.pixels[y * picture.size + x] >> 24
}

fn filled(path: &str, size: usize) -> Picture {
    let mut picture = Picture::new(size);
    let outline = Outline::parse(path, 1.0).expect("a valid path");
    picture.fill(&outline, &Paint::Solid(Color(0xFF_FF_FF), 1.0));
    picture
}

/// Covered area in pixels.
fn covered(picture: &Picture) -> f64 {
    picture
        .pixels
        .iter()
        .map(|pixel| f64::from(pixel >> 24) / 255.0)
        .sum()
}

#[test]
fn a_square_covers_exactly_its_pixels() {
    let picture = filled("M2 2L6 2L6 6L2 6Z", 8);
    assert_eq!(alpha(&picture, 2, 2), 255);
    assert_eq!(alpha(&picture, 5, 5), 255);
    assert_eq!(alpha(&picture, 1, 2), 0);
    assert_eq!(alpha(&picture, 6, 5), 0);
    assert!((covered(&picture) - 16.0).abs() < 0.01);
}

#[test]
fn half_covered_pixels_are_half_opaque() {
    let picture = filled("M1.5 1L3 1L3 3L1.5 3Z", 4);
    assert!((126..=129).contains(&alpha(&picture, 1, 1)));
    assert_eq!(alpha(&picture, 2, 1), 255);
}

#[test]
fn slopes_and_curves_have_the_right_area() {
    let triangle = filled("M1 1L31 1L1 31Z", 32);
    assert!((covered(&triangle) - 450.0).abs() < 1.0);
    let circle = filled("M2 16A14 14 0 1 1 30 16A14 14 0 1 1 2 16Z", 32);
    let area = std::f64::consts::PI * 14.0 * 14.0;
    assert!((covered(&circle) - area).abs() < area * 0.01);
    let flat = filled("M0 3L32 5L32 9L0 7Z", 32);
    assert!((covered(&flat) - 128.0).abs() < 0.5);
}

#[test]
fn shapes_beyond_the_edge_are_cut() {
    let picture = filled("M-10 -10L20 -10L20 20L-10 20Z", 8);
    assert!((covered(&picture) - 64.0).abs() < 0.01);
}

#[test]
fn a_stroke_has_its_width_and_round_ends() {
    let mut picture = Picture::new(32);
    let line = Outline::parse("M6 16L26 16", 1.0).expect("a valid path");
    picture.stroke(&line, 4.0, &Paint::Solid(Color(0), 1.0));
    let area = 20.0 * 4.0 + std::f64::consts::PI * 4.0;
    assert!((covered(&picture) - area).abs() < 3.0);
    assert_eq!(alpha(&picture, 16, 15), 255);
}

#[test]
fn paths_with_wrong_text_are_refused() {
    for text in ["L1 1", "M1", "M1 1X2 2", "M1 1L2 2 garbage"] {
        assert_eq!(Outline::parse(text, 1.0), None, "{text}");
    }
}

#[test]
fn every_drawing_becomes_a_picture_in_every_size() {
    let drawings = Drawings::new(String::new());
    let palette = Palette::dark();
    let inks = Inks {
        palette: &palette,
        current: palette.text,
    };
    let names: Vec<&str> = drawings.names().collect();
    assert!(names.len() > 60, "{}", names.len());
    for name in names {
        for size in [8, 16, 20, 32, 40] {
            let picture = drawings.picture(name, size, &inks).expect(name);
            assert!(
                picture.pixels.iter().any(|pixel| pixel >> 24 > 128),
                "{name}"
            );
        }
    }
}

#[test]
fn drawings_from_a_file_come_first() {
    let extra = String::from("# note\n\ndrawing allow 4\nfill 102030 M0 0L4 0L4 4L0 4Z\n");
    let palette = Palette::light();
    let inks = Inks {
        palette: &palette,
        current: palette.text,
    };
    let picture = Drawings::new(extra)
        .picture("allow", 4, &inks)
        .expect("a picture");
    assert!(picture.pixels.iter().all(|pixel| *pixel == 0xFF10_2030));
}

const CONTROLS: [Kind; 10] = [
    Kind::Search,
    Kind::Mode,
    Kind::Profile,
    Kind::Minimize,
    Kind::Maximize,
    Kind::Close,
    Kind::Tool,
    Kind::Quick,
    Kind::Header,
    Kind::View,
];

fn check_places(scene: &Scene, place: &str) {
    let window = Rect::new(0, 0, scene.size.0, scene.size.1);
    let controls: Vec<_> = scene
        .parts
        .iter()
        .filter(|part| CONTROLS.contains(&part.id.kind))
        .collect();
    for (at, part) in controls.iter().enumerate() {
        let id = part.id;
        assert_eq!(part.rect.intersect(window), part.rect, "{id:?} {place}");
        for other in &controls[at + 1..] {
            let common = part.rect.intersect(other.rect);
            assert!(common.is_empty(), "{id:?} is over {:?} {place}", other.id);
        }
    }
}

#[test]
fn all_controls_stay_inside_the_window_and_apart() {
    for (size, dpi) in SIZES.iter().flat_map(|size| SCALES.map(|dpi| (*size, dpi))) {
        for view in [OVERVIEW, APPS] {
            let mut app = App::new();
            app.show(view);
            let scene = scene(&app, size, dpi);
            check_places(&scene, &format!("at {size:?} and {dpi}"));
            let least = if view == APPS {
                40 * dpi / DESIGN_DPI
            } else {
                0
            };
            assert!(scene.find.width() >= least, "{size:?} {dpi}");
        }
    }
}

#[test]
fn the_overview_says_everything_in_every_size() {
    let mut app = App::new();
    app.show(OVERVIEW);
    for (size, dpi) in SIZES.iter().flat_map(|size| SCALES.map(|dpi| (*size, dpi))) {
        let scene = scene(&app, size, dpi);
        let place = format!("{size:?} {dpi}");
        let button = scene.part(Id::of(Kind::Review)).expect(&place).rect;
        let line = scene.part(Id::of(Kind::Status)).expect(&place).rect;
        assert!(button.intersect(line).is_empty(), "{place}");
        for (name, _) in WALL {
            let shows = |shape: &Shape| matches!(shape, Shape::Text { text, .. } if text == name);
            assert!(scene.shapes.iter().any(shows), "{name} {place}");
        }
    }
}

#[test]
fn pointer_targets_are_at_least_24_pixels() {
    for dpi in SCALES {
        let least = 24 * dpi / DESIGN_DPI;
        for part in scene(&App::new(), (1180, 740), dpi).parts {
            let small = part.rect.width() < least || part.rect.height() < least;
            let is_text = matches!(part.id.kind, Kind::Status | Kind::Title | Kind::Fact);
            assert!(!small || is_text, "{:?} {:?}", part.id, part.rect);
        }
    }
}

#[test]
fn every_part_has_a_name() {
    for view in [OVERVIEW, APPS, 5] {
        let mut app = App::new();
        app.show(view);
        app.choose(3, Modifiers::default());
        for part in scene(&app, (1180, 740), DESIGN_DPI).parts {
            let may_be_empty = part.id.kind == Kind::Cell;
            assert!(may_be_empty || !part.name.is_empty(), "{:?}", part.id);
        }
    }
}

#[test]
fn text_has_enough_contrast_in_every_theme() {
    let palettes = [
        Palette::light(),
        Palette::dark(),
        Palette::contrast(&SystemColors::example()),
    ];
    for palette in palettes {
        let on_selected = palette.on_selected.unwrap_or(palette.text);
        for (text, below) in [
            (palette.text, palette.background),
            (palette.text, palette.surface),
            (palette.muted, palette.surface),
            (palette.muted, palette.background),
            (palette.stop, palette.raised),
            (palette.pause, palette.raised),
            (palette.on_accent, palette.accent),
            (on_selected, palette.accent_soft),
        ] {
            assert!(text.contrast(below) >= 4.5, "{text:?} on {below:?}");
        }
    }
}

#[test]
fn the_list_shows_all_programs_sorted_by_time() {
    let app = App::new();
    assert_eq!(app.order.len(), PROGRAMS);
    let minutes: Vec<u32> = app
        .order
        .iter()
        .map(|i| app.program(*i).minutes_ago)
        .collect();
    assert!(minutes.is_sorted());
}

#[test]
fn search_and_filter_work_together() {
    let mut app = App::new();
    app.search(String::from("contoso MAIL"));
    assert!(app.order.len() > 1);
    assert!(app
        .order
        .iter()
        .all(|i| app.program(*i).name.starts_with("Mail")));
    app.filter(Access::Blocked);
    assert!(app.order.is_empty());
    app.filter(Access::Blocked);
    app.search(String::new());
    assert_eq!(app.order.len(), PROGRAMS);
}

#[test]
fn sorting_twice_turns_the_order_around() {
    let mut app = App::new();
    app.sort_by(Column::Name);
    let first = app.order.clone();
    app.sort_by(Column::Name);
    let name = |index: u16| app.program(index).name.to_lowercase();
    assert!(first.is_sorted_by(|a, b| name(*a) <= name(*b)));
    assert!(app.order.is_sorted_by(|a, b| name(*a) >= name(*b)));
}

#[test]
fn shift_selects_a_range_and_control_adds() {
    let mut app = App::new();
    app.go_to(2, Modifiers::default());
    let shift = Modifiers {
        shift: true,
        ..Modifiers::default()
    };
    app.go_to(5, shift);
    assert_eq!(app.selected.len(), 4);
    app.go_to(9, CONTROL);
    assert_eq!(app.selected.len(), 5);
    app.go_to(9, CONTROL);
    assert_eq!(app.selected.len(), 4);
}

#[test]
fn removed_programs_stay_away() {
    let mut app = App::new();
    app.go_to(0, Modifiers::default());
    let gone = app.current;
    app.remove();
    app.sort_by(Column::Name);
    assert_eq!(app.order.len(), PROGRAMS - 1);
    assert!(!app.order.contains(&gone));
}

#[test]
fn a_pause_is_not_applied_to_blocked_programs() {
    let mut app = App::new();
    let blocked = app.count(Access::Blocked);
    assert!(blocked > 0);
    app.mode = Mode::Pause;
    assert_eq!(app.count(Access::Blocked), 0);
    assert!(app.count(Access::Idle) >= blocked);
}

#[test]
fn tab_reaches_every_group_and_comes_back() {
    let mut app = App::new();
    app.go_to(3, Modifiers::default());
    let mut seen = vec![app.focus.kind];
    loop {
        type_keys(&mut app, &[Key::Tab]);
        if app.focus.kind == seen[0] {
            break;
        }
        assert!(
            !seen.contains(&app.focus.kind),
            "{:?} twice",
            app.focus.kind
        );
        seen.push(app.focus.kind);
    }
    for kind in [
        Kind::Search,
        Kind::Mode,
        Kind::Profile,
        Kind::View,
        Kind::Tool,
        Kind::Find,
        Kind::Quick,
        Kind::File,
    ] {
        assert!(seen.contains(&kind), "{kind:?}");
    }
    let back = Modifiers {
        shift: true,
        ..Modifiers::default()
    };
    let scene = scene(&app, (1180, 740), DESIGN_DPI);
    desk(&mut app, &scene).key(Key::Tab, back);
    assert_eq!(Some(&app.focus.kind), seen.last());
}

#[test]
fn arrow_keys_move_in_the_list_and_keep_the_row_visible() {
    let mut app = App::new();
    type_keys(&mut app, &[Key::End]);
    let scene = scene(&app, (1180, 740), DESIGN_DPI);
    let row = scene.part(focused(&app)).expect("the row is laid out").rect;
    assert_eq!(row.intersect(scene.viewport), row);
    type_keys(&mut app, &[Key::Up, Key::Home, Key::Down, Key::PageDown]);
    assert_eq!(app.position(), 11);
    assert_eq!(app.selected.len(), 1);
}

#[test]
fn enter_shows_details_and_space_turns_access_around() {
    let mut app = App::new();
    type_keys(&mut app, &[Key::Home, Key::Enter]);
    assert_eq!(app.done, [Command::Details]);
    let before = app.program(app.current).allowed;
    type_keys(&mut app, &[Key::Space]);
    assert_eq!(app.program(app.current).allowed, !before);
}

#[test]
fn shortcuts_follow_the_design() {
    let mut app = App::new();
    app.go_to(1, Modifiers::default());
    let scene = plain();
    let both = Modifiers {
        shift: true,
        ..CONTROL
    };
    for (key, held, command) in [
        (Key::Letter('B'), ALT, Command::Block),
        (Key::Letter('A'), ALT, Command::Allow),
        (Key::Letter('O'), both, Command::OpenFolder),
        (Key::Letter('C'), both, Command::CopyPath),
        (Key::Enter, ALT, Command::FileProperties),
        (Key::Letter('N'), CONTROL, Command::CreateRule),
        (Key::Delete, Modifiers::default(), Command::Remove),
    ] {
        desk(&mut app, &scene).key(key, held);
        assert_eq!(app.done.last(), Some(&command));
    }
    let effect = desk(&mut app, &scene).key(Key::Letter('F'), CONTROL);
    assert_eq!(effect, Some(Effect::FocusField));
}

#[test]
fn the_menu_key_opens_the_menu_of_the_row() {
    let mut app = App::new();
    let scene = plain();
    let effect = desk(&mut app, &scene).key(Key::Menu, Modifiers::default());
    let Some(Effect::Menu { entries, .. }) = effect else {
        panic!("no menu: {effect:?}");
    };
    let Some(Entry::Item(first)) = entries.first() else {
        panic!("no first entry");
    };
    assert!(first.is_default && first.command == Command::Details);
    assert_eq!(app.selected.len(), 1);
}

#[test]
fn menus_name_every_command_with_an_icon() {
    let mut app = App::new();
    app.go_to(0, Modifiers::default());
    let drawings = Drawings::new(String::new());
    let names: Vec<&str> = drawings.names().collect();
    for entry in program_menu(&app).into_iter().chain(tray_menu(&app)) {
        if let Entry::Item(item) = entry {
            assert!(!item.text.is_empty());
            assert!(names.contains(&item.icon), "{}", item.icon);
        }
    }
}

#[test]
fn views_in_menus_are_the_ones_that_they_name() {
    let app = App::new();
    for entry in tray_menu(&app) {
        if let Entry::Item(item) = entry {
            if let Command::ShowView(view) = item.command {
                let name = VIEWS[usize::from(view)].0;
                assert!(item.text == name || item.is_default, "{} {name}", item.text);
            }
        }
    }
}

#[test]
fn a_click_on_the_state_changes_only_this_program() {
    let mut app = App::new();
    let scene = plain();
    let program = app.order[4];
    let cell = Id {
        kind: Kind::Cell,
        index: program,
        column: 1,
    };
    let rect = scene.part(cell).expect("a visible cell").rect;
    let before = app.program(program).allowed;
    desk(&mut app, &scene).press(rect.left + 30, rect.top + 16, Modifiers::default());
    assert_eq!(app.program(program).allowed, !before);
    desk(&mut app, &scene).press(rect.left + 125, rect.top + 16, Modifiers::default());
    assert_eq!(app.program(program).allowed, !before);
}

#[test]
fn scrolling_stops_at_both_ends() {
    let mut app = App::new();
    let scene = plain();
    desk(&mut app, &scene).scroll_by(-500);
    assert_eq!(app.scroll, 0);
    desk(&mut app, &scene).scroll_by(i32::MAX / 2);
    assert_eq!(app.scroll, scene.content_height - scene.viewport.height());
}

#[test]
fn arrow_keys_walk_over_the_wall() {
    let mut app = App::new();
    app.show(OVERVIEW);
    app.focus = Id::at(Kind::Brick, 0);
    type_keys(&mut app, &[Key::Right, Key::Right, Key::Down]);
    assert_eq!((app.focus.index, app.focus.column), (1, 2));
    type_keys(&mut app, &[Key::Up, Key::Up, Key::Left]);
    assert_eq!((app.focus.index, app.focus.column), (0, 1));
}

#[test]
fn ids_survive_a_window_message() {
    for id in plain().parts.iter().map(|part| part.id) {
        assert_eq!(unpack(pack(id)), Some(id));
    }
    assert_eq!(unpack(usize::MAX), None);
    assert_eq!(Act::from_number(2), Some(Act::Select));
    assert_eq!(Act::from_number(9), None);
}

fn shared(view: u16) -> Shared {
    let mut app = App::new();
    app.show(view);
    let scene = scene(&app, (1180, 740), DESIGN_DPI);
    Shared {
        app,
        scene,
        dpi: DESIGN_DPI,
    }
}

#[test]
fn every_part_is_reached_from_the_window() {
    for view in [OVERVIEW, APPS] {
        let shared = shared(view);
        let mut open = shared.children(Id::WINDOW);
        let mut reached = Vec::new();
        while let Some(id) = open.pop() {
            assert!(!reached.contains(&id), "{id:?} twice");
            reached.push(id);
            open.extend(shared.children(id));
        }
        for part in &shared.scene.parts {
            assert!(reached.contains(&part.id), "{:?}", part.id);
        }
    }
}

#[test]
fn rows_out_of_view_have_a_name_and_no_place() {
    let shared = shared(APPS);
    let rows = shared.children(Id::GRID);
    assert_eq!(
        rows.iter().filter(|id| id.kind == Kind::Row).count(),
        PROGRAMS
    );
    let last = shared.describe(*rows.last().expect("rows")).expect("a row");
    assert!(last.rect.is_empty());
    assert!(last.name.contains(", "));
}

#[test]
fn a_cache_drops_the_oldest_entry() {
    let mut cache = Cache::new(2);
    for key in [1, 2, 3] {
        cache.put(key, key);
    }
    assert_eq!(
        (cache.get(&1), cache.get(&2), cache.len()),
        (None, Some(&2), 2)
    );
}

#[test]
fn round_corners_and_rings_look_the_same_in_every_band() {
    use crate::canvas::Painter;
    use crate::gallery::Gallery;
    use crate::gdi::Gdi;
    // Higher than one band, so that the shape is put together from several.
    let (size, color) = ((60, 150), Color(0x20_40_60));
    let shape = |ring| Shape::Round {
        rect: Rect::new(5, 5, 50, 140),
        radius: 8,
        ring,
        color,
    };
    let draw = |ring| {
        let gallery = Gallery::new(Drawings::new(String::new()), Palette::light(), Vec::new());
        let whole = Rect::new(0, 0, size.0, size.1);
        let shapes = vec![Shape::Fill(whole, Color(0xFF_FF_FF)), shape(ring)];
        let scene = Scene {
            size,
            shapes,
            ..Scene::default()
        };
        let mut painter = Gdi::new(DESIGN_DPI, gallery).expect("a painter");
        let pixels = painter.snapshot(&scene).expect("a picture").pixels;
        move |x: usize, y: usize| pixels[y * 60 + x] & 0x00FF_FFFF
    };
    let (filled, ring) = (draw(None), draw(Some(2)));
    for y in [30, 64, 100, 128] {
        assert_eq!((filled(5, y), filled(30, y)), (color.0, color.0), "{y}");
        assert_eq!((ring(6, y), ring(30, y)), (color.0, 0xFF_FF_FF), "{y}");
        assert_eq!((filled(4, y), ring(55, y)), (0xFF_FF_FF, 0xFF_FF_FF), "{y}");
    }
    assert_eq!((ring(30, 5), ring(30, 144)), (color.0, color.0));
    assert_eq!(filled(5, 5), 0xFF_FF_FF);
    // The four corners mirror each other.
    for (x, y) in [(6, 7), (8, 6), (7, 9)] {
        let mirrored = [
            filled(59 - x, y),
            filled(x, 149 - y),
            filled(59 - x, 149 - y),
        ];
        assert!(
            mirrored.iter().all(|pixel| *pixel == filled(x, y)),
            "{x} {y}"
        );
    }
}
