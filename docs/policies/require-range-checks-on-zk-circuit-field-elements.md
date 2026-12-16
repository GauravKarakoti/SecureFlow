# Require Range Checks on ZK Circuit Field Elements

## Why It Matters

In zero-knowledge circuits, all variables are elements of a Galois field modulo a large prime. If input values representing bounded integers or booleans lack explicit range constraints, a malicious prover can provide numbers greater than the expected bit length that wrap around and bypass logic.

## Vulnerable Example

```circom
// Vulnerable: no range proof verifying that amount <= balance
template Transfer() {
    signal input balance;
    signal input amount;
    signal output remainder;
    remainder <== balance - amount;
}
```

## How to Fix

Add explicit range-check components (e.g. `Num2Bits` or `LessThan` templates) to constrain the bit width of field elements.

## Remediated Example

```circom
// Remediated: range constraint enforces amount <= balance
template Transfer(n) {
    signal input balance;
    signal input amount;
    signal output remainder;
    component check = GreaterEqThan(n);
    check.in[0] <== balance;
    check.in[1] <== amount;
    check.out === 1;
    remainder <== balance - amount;
}
```

## Configuration References

- [`.secureflow.yml`](../../.secureflow.yml) - Repository-level YAML configuration.
- [`.secureflow.json`](../../.secureflow.json) - Repository-level JSON configuration.
