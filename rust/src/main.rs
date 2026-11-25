//! CLI STDIO L7 Filter Binary (`mcp-trust-guard-rs`).

use std::io::{self, BufRead, Write};

use mcp_trust_spend_guard_rs::{classify_stdio_line, StdioFrameKind};

fn main() -> io::Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();

    for line_res in stdin.lock().lines() {
        let line = line_res?;
        if line.trim().is_empty() {
            continue;
        }
        match classify_stdio_line(&line) {
            StdioFrameKind::ValidJsonRpc(frame) => {
                writeln!(stdout, "{frame}")?;
                stdout.flush()?;
            }
            StdioFrameKind::DivertedStderr(noise) => {
                writeln!(stderr, "[MCP-STDIO-SANITIZER] {noise}")?;
                stderr.flush()?;
            }
        }
    }
    Ok(())
}
