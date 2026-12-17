# The `ethdilithium-nttfw256-evm` reference reverts on a valid ML-DSA-44 signature that its pinned upstream accepts

**Track:** `pq-ratchets`, target `ethdilithium-nttfw256-evm` (Epoch 3, `reference.hex` SHA-256 `47a45596e49dfcac2cb7231e1644ba2ef60f95881574b458076ea4e73a8ba24d`).

**Kind:** counterexample to the target's input-domain statement, replayed through the full upstream verifier.

## Claim

The target rejects any input lane `>= q` and says this matches all three `nttFw` call sites in ETHDILITHIUM. One call site breaks that rule. Upstream's `unpackZ` encodes a zero coefficient of `z` as `q`, and `dilithiumCore2` passes that value straight to `nttFw`. Upstream handles it correctly. The enrolled reference reverts.

Vector 93 of the KAT file shipped in the upstream repository has such a coefficient. The unmodified verifier returns `true` for it. With the enrolled reference computing the NTT of `z`, the same call reverts. The 25,897-gas frontier (PR 802) reverts too.

About 1 in 256 valid ML-DSA-44 signatures contains a zero in `z`, so a drop-in replacement built from this target would fail on them.

## Where the statement appears

The target description says: "Every input lane must be < q (matching all 3 call sites on main), else revert". The header of the reference names the three sites and says each one "feeds canonical coefficients in [0, q)":

https://github.com/MuncleUscles/pq-ratchets/blob/680766e8878bc53d2093c767db8afe2762798422/baselines/ethdilithium-nttfw256-evm/Reference.sol#L8-L11

| `nttFw` call site at the pinned commit | Input | In `[0, q)`? |
|---|---|---|
| `ZKNOX_dilithium.sol`, line 153 | challenge `c`, values 0, 1, `q - 1` | yes |
| `ZKNOX_ethdilithium.sol`, line 160 | challenge `c`, values 0, 1, `q - 1` | yes |
| `ZKNOX_dilithium_core.sol`, line 190 | `z` from `unpackZ` | no, zero arrives as `q` |

## Why zero becomes q

Line 120 of `ZKNOX_dilithium_core.sol` decodes each 18-bit field, with `_gamma1 = 131072`:

```solidity
coeffs[j] = alteredCoeff < _gamma1 ? _gamma1 - alteredCoeff : _q + _gamma1 - alteredCoeff;
```

https://github.com/ZKNoxHQ/ETHDILITHIUM/blob/f9f4fe1d84e68304b425e054c273c276fe44ba11/src/ZKNOX_dilithium_core.sol#L120

A zero coefficient is packed as the field 131072. The comparison is strict, so the second branch runs and returns `q + 131072 - 131072 = q`. I checked all 2^18 fields: 131072 is the only one that maps to a value `>= q`.

The value then passes the norm check, because line 141 of `ZKNOX_dilithium.sol` rejects a coefficient only when both `zij` and `q - zij` exceed the bound, and `q - q = 0`. It reaches line 190 unchanged. Upstream `nttFw` uses `mulmod` and `addmod` throughout, so `q` and 0 give the same output.

The enrolled wrapper adds a range check that upstream doesn't have, and that check rejects `q`. The NTT code below it is a verbatim copy.

## Counterexample

File: https://github.com/ZKNoxHQ/ETHDILITHIUM/blob/f9f4fe1d84e68304b425e054c273c276fe44ba11/pythonref/assets/PQCsignKAT_Dilithium2.rsp

SHA-256: `1d29c3b4ec68e3455f87f49b3386a2a6fc5e167c76e476c4770317ffbb97d242`

In vector 93, polynomial 1 of `z` has a zero at index 179. It is the only one of the 100 vectors with a zero in `z`. Upstream's own generator script, set to vector 93, reproduces the public key, message and signature byte for byte and writes the Foundry test I used.

Results with Foundry 1.7.1, solc 0.8.30, `--evm-version prague`:

| Run | NTT of `z` computed by | `verify` |
|---|---|---|
| KAT 93 | upstream `nttFw` | `true` |
| KAT 93 | enrolled `reference.hex` | reverts |
| KAT 93 | 25,897-gas frontier | reverts |
| KAT 0, no zero in `z` (control) | enrolled `reference.hex` | `true` |

The control shows that the adapter between upstream's 256-word layout and the target's 32-word layout works.

The checker proves each credited rung equal to the reference on all calldata, so every credited rung of this target reverts on this input.

## How often it happens

The signer only releases a signature if every coefficient of `z` is at most 130,993 in absolute value. Accepted coefficients are uniform over those 261,987 values, under the usual model of the rejection step. With 1,024 coefficients:

`1 - (1 - 1/261987)^1024 = 0.390%`, or about 1 signature in 256.

## Reproduce

1. Find the zero coefficient. This needs only Python 3 and the KAT file, saved as `kat.rsp`:

```python
for line in open("kat.rsp"):
    if line.startswith("count"): n = int(line.split("=")[1])
    if line.startswith("sm ="):
        z = bytes.fromhex(line.split("=")[1])[32:2336]
        for p in range(4):
            v = int.from_bytes(z[576*p:576*p+576], "little")
            for i in range(256):
                if (v >> 18*i) & 0x3ffff == 1 << 17: print(n, p, i)
```

It prints `93 1 179`.

2. Check out ETHDILITHIUM at `f9f4fe1d84e68304b425e054c273c276fe44ba11` with submodules. In the [KAT example generator](https://github.com/ZKNoxHQ/ETHDILITHIUM/blob/f9f4fe1d84e68304b425e054c273c276fe44ba11/pythonref/dilithium_py/generate_KAT_example.py), set `count = 93` and advance the DRBG past the first 93 vectors (48 seed bytes, then `mlen` message bytes, for each one). Run it as a Python module (`python -m dilithium_py.generate_KAT_example`), then run the generated `testVerify`. It passes.

3. In the test, `vm.etch` the bytes of `reference.hex` at `0xA11CE`. Add the function below to `ZKNOX_dilithium_core.sol`, import `expand` and `compact` there, and call it in place of `nttFw(z[i])` in `dilithiumCore2`. Change `pure` to `view` on `dilithiumCore2` and `verifyInternal`. The ETH verifier, the Python signer contract, the deployment scripts and the other tests no longer compile after that change, so delete them from the working copy. The test now reverts.

```solidity
function enrolledNttFw(uint256[] memory a) view returns (uint256[] memory) {
    uint256[] memory c = compact(a);
    bytes memory cd = new bytes(1028);
    assembly ("memory-safe") {
        mstore(add(cd, 32), shl(224, 0xdf496439))
        mcopy(add(cd, 36), add(c, 32), 1024)
        if iszero(staticcall(gas(), 0xA11CE, add(cd, 32), 1028, add(c, 32), 1024)) { revert(0, 0) }
    }
    return expand(c);
}
```

## Fixes

Upstream can make the target's statement true by changing one character on line 120: `alteredCoeff <= _gamma1`. Zero then decodes to 0. I ran this change with KAT 93, and the verifier returns `true` with both the enrolled reference and the 25,897-gas frontier in place.

On the track side, the description can say that the caller must reduce `z` first. A reference that accepts `q` would also work, but it needs a new ratchet id, because the reference hash changes.

Until one of these lands, anyone moving a rung of this target into ETHDILITHIUM should apply the one-character change along with it.

## Scope

ETHDILITHIUM verifies KAT 93 correctly, and this note reports no flaw in it or in ML-DSA. The equivalence proofs and gas figures of the credited rungs stay valid for the enrolled reference. The sibling target `ethdilithium-nttinv256-evm` has the same range check, but its only call site passes `vecSubMulMod` outputs, which are below `q`. The frequency is computed from the model above; the KAT file gives one case in 100.
