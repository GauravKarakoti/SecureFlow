# Flag Unchecked Arithmetic in Smart Contracts

## Why It Matters

Bypassing compiler arithmetic checks in Solidity via `unchecked {}` blocks or using unchecked integer arithmetic in Rust programs can allow values to overflow or underflow silently, corrupting balances or token supplies.

## Vulnerable Example

```solidity
// Vulnerable: unchecked block allows underflow if amount > balance
function debit(address account, uint256 amount) public {
    unchecked {
        balances[account] -= amount;
    }
}
```

## How to Fix

Rely on Solidity 0.8+ default checked arithmetic or explicitly validate preconditions before entering `unchecked {}` blocks.

## Remediated Example

```solidity
// Remediated: explicit bounds verification
function debit(address account, uint256 amount) public {
    require(balances[account] >= amount, "Insufficient account balance");
    unchecked {
        balances[account] -= amount;
    }
}
```

## Configuration References

- [`.secureflow.yml`](../../.secureflow.yml) - Repository-level YAML configuration.
- [`.secureflow.json`](../../.secureflow.json) - Repository-level JSON configuration.
