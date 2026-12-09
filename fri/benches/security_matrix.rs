//! Parameter tradeoffs, not an empirical proof of cryptographic security.
use std::{
	env,
	error::Error,
	fs::{self, File},
	hint::black_box,
	io::{BufWriter, Write},
	path::PathBuf,
	process::Command,
	time::Instant,
};

use avail_fri::{BytesEncoder, FriBiniusPCS, FriParamsVersion, B128};
use binius_iop::fri::calculate_n_test_queries;
use codec::Encode;
use rand::{rngs::StdRng, RngCore, SeedableRng};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn numbers(name: &str, default: &str) -> Result<Vec<usize>> {
	let values = env::var(name).unwrap_or_else(|_| default.into());
	let parsed = values
		.split(',')
		.map(|v| v.trim().parse::<usize>())
		.collect::<std::result::Result<Vec<_>, _>>()?;
	if parsed.is_empty() || parsed.contains(&0) {
		return Err(format!("{name} must contain positive comma-separated integers").into());
	}
	Ok(parsed)
}

fn count(name: &str, default: usize) -> Result<usize> {
	Ok(env::var(name).map_or(Ok(default), |v| v.parse())?)
}

fn median(values: &mut [f64]) -> f64 {
	values.sort_by(f64::total_cmp);
	let mid = values.len() / 2;
	if values.len() % 2 == 0 {
		(values[mid - 1] + values[mid]) / 2.0
	} else {
		values[mid]
	}
}

fn main() -> Result<()> {
	for argument in env::args().skip(1) {
		match argument.as_str() {
			"--bench" => {}, // Cargo supplies this to harness-free benchmarks.
			"--help" | "-h" => {
				println!("FRI matrix benchmark. See fri/benches/SECURITY_MATRIX.md.\nConfigure with FRI_SIZES_BYTES, FRI_LOG_INV_RATES, FRI_QUERIES, FRI_ARITIES,\nFRI_SAMPLES, FRI_WARMUPS and FRI_OUTPUT_DIR.");
				return Ok(());
			},
			_ => return Err(format!("unknown argument: {argument}; use --help").into()),
		}
	}
	let sizes = numbers("FRI_SIZES_BYTES", "2097152")?;
	let rates = numbers("FRI_LOG_INV_RATES", "1,2,3")?;
	let queries = numbers("FRI_QUERIES", "128,193,256,309")?;
	let arities = numbers("FRI_ARITIES", "2,4")?;
	let samples = count("FRI_SAMPLES", 5)?;
	let warmups = count("FRI_WARMUPS", 1)?;
	if samples == 0 {
		return Err("FRI_SAMPLES must be positive".into());
	}
	if rates.iter().any(|&r| r > 8) {
		return Err("FRI_LOG_INV_RATES above 8 are disabled to limit accidental allocation".into());
	}
	// Cargo launches benchmarks in the crate directory. Resolve relative outputs
	// against the workspace so the documented paths work from either directory.
	let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
	let output = workspace
		.join(env::var("FRI_OUTPUT_DIR").unwrap_or_else(|_| "target/fri-security-matrix".into()));
	fs::create_dir_all(&output)?;
	let mut csv = BufWriter::new(File::create(output.join("samples.csv"))?);
	let mut report = BufWriter::new(File::create(output.join("report.md"))?);
	writeln!(report, "# FRI parameter benchmark\n")?;
	writeln!(report, "Query bits use the pinned Binius unique-decoding-radius estimator: `-q * log2((1 + 2^-r)/2)`. They exclude folding, PCS and Fiat–Shamir errors; they are not total security bits.\n")?;
	writeln!(report, "OS: {}; architecture: {}; available CPUs: {}; parallel feature: {}; RAYON_NUM_THREADS: {}; warmups: {}; measured samples/config: {}.\n",
        env::consts::OS, env::consts::ARCH, std::thread::available_parallelism()?,
        cfg!(feature = "parallel"), env::var("RAYON_NUM_THREADS").unwrap_or_else(|_| "unset".into()), warmups, samples)?;
	for (label, program, args) in [
		("Compiler", "rustc", vec!["--version"]),
		(
			"Git revision (working tree may have changes)",
			"git",
			vec!["rev-parse", "HEAD"],
		),
	] {
		let value = Command::new(program)
			.args(args)
			.output()
			.ok()
			.filter(|out| out.status.success())
			.map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
			.unwrap_or_else(|| "unavailable".into());
		writeln!(report, "{label}: `{value}`.\n")?;
	}
	writeln!(report, "Sizes are bytes. Times are median milliseconds. Full per-sample measurements are in `samples.csv`.\n")?;
	writeln!(report, "| Blob | log inverse rate | Queries | Arity | Query bits | Codeword | Bundle | Sampling proof | Encode ms | Context ms | Commit ms | Claim ms | Prove ms | Verify ms | Sampling prove ms | Sampling verify ms |")?;
	writeln!(
		report,
		"|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"
	)?;
	writeln!(csv, "blob_bytes,log_inv_rate,rate,queries,arity,log_num_shares,query_phase_bits,queries_for_80_query_bits,queries_for_128_query_bits,sample,padded_mle_bytes,mle_log_len,total_n_vars,log_batch_size,fold_rounds,fold_schedule,codeword_elements,codeword_bytes,commitment_bytes,eval_transcript_bytes,extra_query_scale_bytes,bundle_scale_bytes,terminate_codeword_bytes,layer_hash_bytes,sampling_cell_bytes,sampling_proof_bytes,encode_ms,context_ms,commit_ms,claim_ms,prove_bundle_ms,verify_bundle_ms,sampling_prove_ms,sampling_verify_ms")?;

	for size in sizes {
		// Seeded random data avoids a compressible patterned input; data generation is untimed.
		let mut data = vec![0u8; size];
		StdRng::from_seed([42; 32]).fill_bytes(&mut data);
		for &rate in &rates {
			for &q in &queries {
				for &arity in &arities {
					eprintln!("FRI: blob={size}, log_inv_rate={rate}, queries={q}, arity={arity}");
					let query_bits = -(q as f64) * ((1.0 + 2f64.powi(-(rate as i32))) / 2.0).log2();
					let mut timings: [Vec<f64>; 8] = std::array::from_fn(|_| Vec::new());
					let mut last_sizes = (0, 0, 0);
					for iteration in 0..warmups
						.checked_add(samples)
						.ok_or("sample count overflow")?
					{
						let start = Instant::now();
						let packed = BytesEncoder::<B128>::new()
							.bytes_to_packed_mle(black_box(&data))
							.map_err(|err| err.to_string())?;
						let encode_ms = start.elapsed().as_secs_f64() * 1000.0;
						let mut cfg = FriParamsVersion::V0.to_config(packed.total_n_vars);
						cfg.log_inv_rate = rate;
						cfg.num_test_queries = q;
						cfg.arity = arity;
						let pcs = FriBiniusPCS::new(cfg);
						let start = Instant::now();
						let ctx = pcs
							.initialize_fri_context::<B128>(packed.packed_mle.log_len())
							.map_err(|err| err.to_string())?;
						let context_ms = start.elapsed().as_secs_f64() * 1000.0;
						let start = Instant::now();
						let committed = pcs
							.commit(black_box(&packed.packed_mle), &ctx)
							.map_err(|err| err.to_string())?;
						let commit_ms = start.elapsed().as_secs_f64() * 1000.0;
						let point = pcs.sample_evaluation_point(&mut StdRng::from_seed([9; 32]));
						let start = Instant::now();
						let claim = pcs
							.calculate_evaluation_claim(black_box(&packed.packed_values), &point)
							.map_err(|err| err.to_string())?;
						let claim_ms = start.elapsed().as_secs_f64() * 1000.0;
						let log_batch = ctx.fri_params.log_batch_size();
						let leaf_count = 1usize << (ctx.fri_params.rs_code().log_len() - log_batch);
						let index = leaf_count / 2;
						let start = Instant::now();
						// Matches the existing benchmark: includes cloning the owned MLE input.
						let (terminal, query_prover, proof) = pcs
							.prove_with_openings::<B128>(
								black_box(packed.packed_mle.clone()),
								&ctx,
								&committed,
								&point,
							)
							.map_err(|err| err.to_string())?;
						let bundle = pcs
							.build_eval_proof_bundle(&proof, &terminal, &query_prover, index)
							.map_err(|err| err.to_string())?;
						let prove_ms = start.elapsed().as_secs_f64() * 1000.0;
						let start = Instant::now();
						pcs.verify_eval_proof_bundle(black_box(&bundle), claim, &point, &ctx)
							.map_err(|err| err.to_string())?;
						let verify_ms = start.elapsed().as_secs_f64() * 1000.0;
						let cells = committed
							.codeword
							.to_ref()
							.chunk(log_batch, index)
							.iter_scalars()
							.collect::<Vec<_>>();
						let start = Instant::now();
						let mut inclusion = pcs
							.inclusion_proof::<B128>(&committed.committed, index)
							.map_err(|err| err.to_string())?;
						let sampling_prove_ms = start.elapsed().as_secs_f64() * 1000.0;
						let sampling_bytes = avail_fri::transcript_to_bytes(&inclusion).len();
						let commitment = avail_fri::FriCommitment {
							digest: committed.commitment.as_slice().try_into()?,
							depth: committed.committed.log_len,
						};
						let start = Instant::now();
						pcs.verify_inclusion_proof(
							&mut inclusion,
							&cells,
							index,
							&ctx,
							&commitment,
						)
						.map_err(|err| err.to_string())?;
						let sampling_verify_ms = start.elapsed().as_secs_f64() * 1000.0;
						// Serialization/size accounting is outside operation timings.
						let bundle_bytes = bundle.encoded_size();
						let codeword_elements = committed.codeword.len();
						let codeword_bytes = codeword_elements
							.checked_mul(16)
							.ok_or("codeword size overflow")?;
						last_sizes = (codeword_bytes, bundle_bytes, sampling_bytes);
						if iteration < warmups {
							continue;
						}
						let times = [
							encode_ms,
							context_ms,
							commit_ms,
							claim_ms,
							prove_ms,
							verify_ms,
							sampling_prove_ms,
							sampling_verify_ms,
						];
						for (values, time) in timings.iter_mut().zip(times) {
							values.push(time);
						}
						let mut fields = vec![
							size.to_string(),
							rate.to_string(),
							2f64.powi(-(rate as i32)).to_string(),
							q.to_string(),
							arity.to_string(),
							cfg.log_num_shares.to_string(),
							format!("{query_bits:.6}"),
							calculate_n_test_queries(80, rate).to_string(),
							calculate_n_test_queries(128, rate).to_string(),
							(iteration - warmups).to_string(),
							(packed.packed_values.len() * 16).to_string(),
							packed.packed_mle.log_len().to_string(),
							packed.total_n_vars.to_string(),
							log_batch.to_string(),
							ctx.fri_params.n_fold_rounds().to_string(),
							ctx.fri_params
								.fold_arities()
								.iter()
								.map(usize::to_string)
								.collect::<Vec<_>>()
								.join(";"),
							codeword_elements.to_string(),
							codeword_bytes.to_string(),
							committed.commitment.len().to_string(),
							bundle.eval_proof.len().to_string(),
							bundle.extra_query.encoded_size().to_string(),
							bundle_bytes.to_string(),
							bundle.extra_query.terminate_codeword.len().to_string(),
							(bundle
								.extra_query
								.layers
								.iter()
								.map(Vec::len)
								.sum::<usize>() * 32)
								.to_string(),
							(cells.len() * 16).to_string(),
							sampling_bytes.to_string(),
						];
						fields.extend(times.map(|v| format!("{v:.6}")));
						writeln!(csv, "{}", fields.join(","))?;
						csv.flush()?;
					}
					let medians = timings
						.iter_mut()
						.map(|v| format!("{:.3}", median(v)))
						.collect::<Vec<_>>();
					writeln!(
						report,
						"| {size} | {rate} | {q} | {arity} | {query_bits:.2} | {} | {} | {} | {} |",
						last_sizes.0,
						last_sizes.1,
						last_sizes.2,
						medians.join(" | ")
					)?;
					report.flush()?;
				}
			}
		}
	}
	eprintln!("Results: {}", output.display());
	Ok(())
}
