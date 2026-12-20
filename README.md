# Auditable Data Quality Proofs for Secure Multi-Party Computation

Artefact for *Auditable Data Quality Proofs for Secure Multi-Party Computation*.

Paper is [Research_Project_Koen_de_Jong.pdf](Research_Project_Koen_de_Jong.pdf).

Three proof systems prove the same data-quality statement over the same synthetic transport-order
dataset, so their cost can be compared: **UltraHonk**, **Groth16** and **Nova**.

## Requirements

`python`, `rust`, `uv`, `nargo` and `bb`.

```bash
uv sync
cargo build --release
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
