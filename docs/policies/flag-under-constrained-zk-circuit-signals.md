# Flag Under-Constrained ZK Circuit Signals

## Why It Matters

In zero-knowledge domain-specific languages like Circom and Aleo Leo, using intermediate signal assignments (`<--` or `=`) without quadratic polynomial equality constraints (`===` or `<==`) produces under-constrained circuits. A malicious prover can forge proofs for invalid witness inputs without satisfying application soundness.

## Vulnerable Example

```circom
// Vulnerable: assignment without polynomial constraint
template Multiply() {
    signal input a;
    signal input b;
    signal output c;
    c <-- a * b;
}
```

## How to Fix

Use constrained assignments (`<==`) or explicitly add quadratic constraints (`===`) to ensure output signals are mathematically bound to inputs.

## Remediated Example

```circom
// Remediated: constrained signal assignment
template Multiply() {
    signal input a;
    signal input b;
    signal output c;
    c <== a * b;
}
```

## Configuration References

- [`.secureflow.yml`](../../.secureflow.yml) - Repository-level YAML configuration.
- [`.secureflow.json`](../../.secureflow.json) - Repository-level JSON configuration.
