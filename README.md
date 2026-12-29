# Auditable Data Quality Proofs for Secure Multi-Party Computation

Artefact for *Auditable Data Quality Proofs for Secure Multi-Party Computation*.

Paper is [Auditable Data Quality Proofs for Secure Multi-Party Computation.pdf](Research_Project_Koen_de_Jong.pdf), presentation is
[Research_Project_Presentation.pdf](Research_Project_Presentation.pdf).

Three proof systems prove the same data-quality statement over the same synthetic transport-order
dataset, so their cost can be compared: **UltraHonk**, **Groth16** and **Nova**.

## Requirements

Tested with Python 3.14 (3.13 or newer), Rust 1.96, `uv` 0.13, `nargo` 1.0.0-beta.26 and
`bb` 5.0.0-nightly.20260522. Noir and Barretenberg change between releases, so other versions may
not compile the circuit.

```bash
uv sync
cargo build --release
```

## Usage

Prove one honest dataset of 20 records with all three backends and check them against the
reference implementation:

```bash
uv run python bench/run.py --record-count 20
```

Run every measurement from the paper (this takes most of a day), or list the stages first:

```bash
uv run python bench/all.py --list
uv run python bench/all.py
```

Results are written to `results/`. Running the Noir backend rewrites `noir/src/constants.nr` for
the dataset it proves.

## Tests

The Noir and Barretenberg binaries must be on `PATH`; some Python tests prove with them.

```bash
cargo test --release
uv run pytest
```

## Structure

The project is structured as follows:

- `bench/` contains the measuring code for the three proof systems.
- `dataset/` contains the rust models for both `groth16` and `nova`.
- `groth16/` contains the Groth16 code.
- `noir/` contains the UltraHonk code.
- `nova/` contains the Nova code.
- `mpc/` contains the MPC side verification in MPyC.
- `shared/` contains the data generation code.

## License

This project is licensed under the MIT License - see the [LICENSE.md](LICENSE.md) file for details.
