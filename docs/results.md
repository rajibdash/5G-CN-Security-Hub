<h1 align="center">Simulation results</h1>

Each row covers 5 independent runs of 5,000 packets. Every packet had two bits flipped after encryption. The tables show how many altered packets the receiver still accepted as valid.

These are packet-model results on synthetic data. They do not describe a radio link, a real 5G stack, or an operator's network.

## Checksum and payload

| Protection | Accepted | Rate | 95% interval | Lowest and highest run |
| --- | --- | --- | --- | --- |
| Encryption only | 12,665 of 25,000 | 50.66% | 50.040% to 51.280% | 2,514 and 2,569 |
| Encryption and bit shuffling | 169 of 25,000 | 0.68% | 0.582% to 0.785% | 28 and 38 |
| Encryption and integrity protection | 0 of 25,000 | 0.00% | 0.000% to 0.015% | 0 and 0 |
| Encryption and application authentication | 0 of 25,000 | 0.00% | 0.000% to 0.015% | 0 and 0 |

## Two payload fields

| Protection | Accepted | Rate | 95% interval | Lowest and highest run |
| --- | --- | --- | --- | --- |
| Encryption only | 12,384 of 25,000 | 49.54% | 48.916% to 50.156% | 2,452 and 2,537 |
| Encryption and bit shuffling | 193 of 25,000 | 0.77% | 0.671% to 0.888% | 33 and 42 |
| Encryption and integrity protection | 0 of 25,000 | 0.00% | 0.000% to 0.015% | 0 and 0 |
| Encryption and application authentication | 0 of 25,000 | 0.00% | 0.000% to 0.015% | 0 and 0 |

## Random bits

| Protection | Accepted | Rate | 95% interval | Lowest and highest run |
| --- | --- | --- | --- | --- |
| Encryption only | 190 of 25,000 | 0.76% | 0.660% to 0.875% | 36 and 41 |
| Encryption and bit shuffling | 174 of 25,000 | 0.70% | 0.600% to 0.807% | 23 and 41 |
| Encryption and integrity protection | 0 of 25,000 | 0.00% | 0.000% to 0.015% | 0 and 0 |
| Encryption and application authentication | 10 of 25,000 | 0.04% | 0.022% to 0.074% | 0 and 4 |

## What the results show

- **Encryption alone does not detect changes.** An attacker who flips matching bits gets about half of the altered packets accepted.
- **Shuffling helps but does not replace integrity protection.** Some altered packets still get through.
- **Integrity protection rejected every altered packet** in these runs. That is not proof that a forgery is impossible.
- **Application authentication protects the data, not the packet headers.** Random flips that cancel out inside the header can pass while the data stays correct.

## Reproduce

```sh
python scripts/data/run_evidence.py
```

The seeds are fixed, so the tables come out the same. Code version (`build_hash`): `b21e98859b3c3a0f`.
