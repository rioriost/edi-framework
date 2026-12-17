use edi_local::p4_protocol::{CapacityBenchmarkObservation, evaluate_capacity_benchmark};
use std::{io, process::ExitCode};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Capacity benchmark rejected: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let observation: CapacityBenchmarkObservation = serde_json::from_reader(io::stdin().lock())?;
    let result = evaluate_capacity_benchmark(&observation)?;
    serde_json::to_writer(io::stdout().lock(), &result)?;
    println!();
    Ok(())
}
