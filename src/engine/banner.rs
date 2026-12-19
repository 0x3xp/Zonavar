use std::io::IsTerminal;

const WIDTH: usize = 77; // width of the wing art

fn grad(i: usize, n: usize, a: (u8, u8, u8), b: (u8, u8, u8)) -> (u8, u8, u8) {
    let t = i as f32 / (n.max(2) - 1) as f32;
    let m = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t) as u8;
    (m(a.0, b.0), m(a.1, b.1), m(a.2, b.2))
}

pub fn print() {
    if !std::io::stderr().is_terminal() {
        return;
    }
    let color = std::env::var_os("NO_COLOR").is_none();

    let paint = |(r, g, b): (u8, u8, u8), bold: bool, t: &str| -> String {
        if color {
            let style = if bold { "1;" } else { "" };
            format!("\x1b[{style}38;2;{r};{g};{b}m{t}\x1b[0m")
        } else {
            t.to_string()
        }
    };

    // centre plain text under the wings, then colour it
    let centred = |text: &str, rgb: (u8, u8, u8), bold: bool| -> String {
        let pad = WIDTH.saturating_sub(text.chars().count()) / 2;
        format!("{}{}", " ".repeat(pad), paint(rgb, bold, text))
    };

    let wings = r#"
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣀⣀⡀⠀⣀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⡀⠀⣀⣀⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⣀⣴⣖⣤⣤⣤⣽⡿⢹⠛⠳⣄⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣴⢾⣿⠟⣻⣟⡿⠧⣴⣦⠤⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⣀⣠⣤⣶⣶⠛⠻⠙⠆⠀⠀⠉⠉⡟⠛⠛⣛⢳⣼⣧⣄⠀⠀⠀⠀⠀⠀⠀⠀⣀⣴⣦⣀⠀⠀⠀⠀⠀⣤⣄⣀⠀⠀⠀⠀⠀⠀⠀⠀⣠⣶⣿⣿⡷⠤⠞⠧⠤⠶⠴⣦⡷⡯⠉⠴⠶⢴⣠⠄⡀⠀⠀⠀⠀
⣠⠾⠟⠛⠡⠤⢀⡀⢸⢂⣠⣶⡶⠶⠶⠶⠛⠛⢓⣳⣿⣿⠛⠑⠷⢄⣀⠀⠀⠀⠀⢸⣽⣿⣿⣴⡀⠀⠀⢀⡐⢯⣽⡟⣤⠀⠀⠀⠀⢀⣤⣾⣿⡿⣷⠷⣝⣻⣙⠲⠦⡤⣼⠖⣲⡗⣤⠤⢀⢀⣀⠱⡜⠩⢦⣤⣀
⠉⠀⠀⠀⠀⢀⣠⣾⣿⣋⠓⠢⡄⠈⢆⣀⣤⡶⠛⣡⡟⠁⠀⠀⠀⠈⣉⠫⢖⣔⡾⢿⡟⢯⢿⣹⡅⠀⠀⢹⣿⢶⢿⣮⣿⡿⣶⣞⢿⣿⣿⣿⣿⡽⡛⢕⡢⢄⡙⣌⣻⠉⠉⢅⠒⠩⢕⠢⢄⡀⠈⠀⠉⠉⠀⠉⠙
⠀⠀⠀⣰⡾⠭⠅⠒⠀⢤⡛⠄⠀⣠⡿⠛⢿⣴⣾⠧⠤⠀⠀⠀⠀⠀⢀⡙⢺⡍⠀⠘⠀⠸⣀⠷⠀⠀⠀⢰⣽⡞⡛⢹⣽⣿⣿⣿⢻⣹⣽⡻⡻⡪⣯⡝⢶⣗⠛⠃⠯⣛⢥⣻⠓⠠⢄⡀⠩⣜⠛⠖⣄⡀⠀⠀⠀
⠀⠀⠸⠍⠀⠀⠀⠀⠀⠀⡇⣿⣞⠋⠀⠐⣦⡟⠅⠲⠐⠆⠀⠀⠠⠄⡀⠈⣾⢷⢠⢀⡴⠊⠁⠀⠀⠀⠀⠀⠘⢛⡿⡼⣜⡘⣯⣹⣍⣯⣳⣮⢷⢾⡿⡌⠉⢻⢏⡲⣀⢹⠙⠳⢦⣄⠀⠈⠐⠛⠃⠀⠲⠹⠆⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⣀⣼⡿⠟⠂⠉⠙⣦⠟⣁⢠⡄⠠⠤⠤⠄⣠⢀⠈⠣⣸⢇⡾⠉⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⠓⢷⣹⡗⡟⣳⡹⣥⢣⡙⢿⣣⣑⢮⣾⣆⠙⢟⡞⠐⠣⢄⡀⢽⢷⣄⡀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⢼⡛⠁⠀⠀⠀⠀⢠⡟⠉⠀⠀⠀⠀⠀⠀⠀⠀⠀⠉⠒⢽⡞⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢫⢣⠛⣵⠙⢜⠋⠉⠒⠵⠈⠙⠀⠈⠋⠢⢌⢦⠀⠀⠀⠉⠉⠪⠵⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠈⠀⠀⠀⠀⠀⠀⠛⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠉⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠋⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠉⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
"#;

    let violet = (185, 85, 240);
    let cyan = (0, 230, 255);
    let rows: Vec<&str> = wings.lines().filter(|l| !l.is_empty()).collect();

    eprintln!();
    for (i, line) in rows.iter().enumerate() {
        eprintln!("{}", paint(grad(i, rows.len(), violet, cyan), false, line));
    }
    eprintln!();
    eprintln!("{}", centred("Z O N A V A R", cyan, true));
    eprintln!("{}", centred("◉━━◉━━◉╌╌ ✖", (255, 80, 100), false));
    eprintln!("{}", centred("Find where your zone drifts", (150, 160, 190), false));
    eprintln!();
}
