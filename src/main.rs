use lizard::runtime::RenderJob;
#[cfg(unix)]
use lizard::text::Fonts;
use std::{
    fs,
    io::{Read, Write},
    path::Path,
};
fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    #[cfg(unix)]
    if args.get(1).map(|x| x.as_str()) == Some("sandbox-self-test") {
        let fonts = Fonts::system()?;
        lizard::sandbox::enter()?;
        let file = fs::File::open("/etc/passwd");
        let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
        let ok = file.is_err() && sock < 0;
        println!(
            "{}",
            serde_json::json!({"filesystem_denied":file.is_err(),"network_denied":sock<0,"fonts_preloaded":fonts.fonts.len()})
        );
        if !ok {
            std::process::exit(1);
        }
        return Ok(());
    }
    if args.get(1).map(|x| x.as_str()) == Some("worker-stdio") {
        return lizard::runtime::run_worker_stdio();
    }
    if args.get(1).map(|x| x.as_str()) == Some("worker") {
        let mut s = String::new();
        std::io::stdin().take(20_000_000).read_to_string(&mut s)?;
        let job: RenderJob = serde_json::from_str(&s)?;
        let (w, h) = (job.width, job.height);
        let (rgba, trace) = lizard::runtime::render_job(job, None)?;
        let out = args
            .get(2)
            .ok_or("worker requires output PNG path in development mode")?;
        lizard::runtime::write_png(Path::new(out), &rgba, w, h)?;
        if let Some(path) = args.get(3) {
            fs::write(path, serde_json::to_vec_pretty(&trace)?)?;
        }
        println!("{}", serde_json::json!({"ok":true,"width":w,"height":h}));
        return Ok(());
    }
    if args.len() < 4 || args[1] != "render" {
        eprintln!(
            "usage: lizard render INPUT.html OUTPUT.png [WIDTH HEIGHT TRACE.json SCROLL]\n       lizard worker OUTPUT.png [TRACE.json] < job.json\nDevelopment renderer: not a complete client or sandbox supervisor."
        );
        std::process::exit(2);
    }
    let w = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(800);
    let h = args.get(5).and_then(|s| s.parse().ok()).unwrap_or(600);
    let job = RenderJob {
        html: fs::read_to_string(&args[2])?,
        width: w,
        height: h,
        scroll: args.get(7).and_then(|s| s.parse().ok()).unwrap_or(0),
        resources: vec![],
        remote_images: vec![],
        diagnostic_trace: args.get(6).is_some(),
        selection_geometry: false,
        raster_scale: 1.0,
    };
    let started = std::time::Instant::now();
    let frame = lizard::runtime::render_isolated(&job)?;
    let trace = frame.metadata;
    lizard::runtime::write_png(Path::new(&args[3]), &frame.rgba, w, h)?;
    if let Some(path) = args.get(6) {
        fs::write(path, serde_json::to_vec_pretty(&trace)?)?;
    }
    println!(
        "{}",
        serde_json::json!({"ok":true,"elapsed_ms":started.elapsed().as_secs_f64()*1000.0,"output":args[3]})
    );
    std::io::stdout().flush()?;
    Ok(())
}
