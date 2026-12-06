# Stage 2: classifier against the adjudicated gold standard

Gold file SHA-256: `fedef997df04e8989e47efccfdaa17ad55e4984b5757a06fd246eb0a5b5c81fc` (record this; it fixes the gold standard).

| Measure | n | Agreement | Cohen's kappa | 95% CI |
|---|---|---|---|---|
| Trust, v3 codes | 220 | 0.96 | 0.94 | 0.89 to 0.98 |
| Trust, v2 codes | 220 | 0.96 | 0.94 | 0.89 to 0.98 |
| Breadth, v3 codes, gold trust not U3 | 209 | 0.94 | 0.93 | 0.88 to 0.96 |
| Breadth, v2 codes, same items | 209 | 0.97 | 0.94 | 0.89 to 0.98 |
| Headline cell S2 x P3a (yes/no) | 220 | 0.98 | 0.94 | 0.86 to 0.99 |

## Independent check: classifier against coder B alone

Coder B never saw the classifier's output, so this row does not depend on coder A or on adjudication.

| Measure | n | Agreement | Cohen's kappa | 95% CI |
|---|---|---|---|---|
| Trust, v3 codes | 220 | 0.95 | 0.92 | 0.87 to 0.96 |
| Breadth, v3 codes, coder B trust not U3 | 212 | 0.92 | 0.90 | 0.86 to 0.95 |
| Headline cell S2 x P3a (yes/no) | 220 | 0.99 | 0.95 | 0.89 to 1.00 |

## Confusion matrices (rows classifier, columns gold)

| classifier \ gold | S0 | S1 | S2 | S3p | S3r | S4 | U1 | U3 |
|---|---|---|---|---|---|---|---|---|
| **S0** | 5 |  |  |  |  |  |  |  |
| **S1** |  | 14 |  |  |  |  |  |  |
| **S2** |  |  | 132 |  |  |  | 2 | 1 |
| **S3p** |  |  |  | 2 |  |  |  |  |
| **S3r** |  |  | 1 |  | 21 |  |  |  |
| **S4** |  |  |  |  |  | 20 |  |  |
| **U1** |  |  | 1 |  |  | 1 | 8 |  |
| **U3** |  |  |  |  |  |  | 2 | 10 |

| classifier \ gold | P0 | P1 | P2 | PCDK | P3b | P3a | PU2 | N/A |
|---|---|---|---|---|---|---|---|---|
| **P0** | 3 |  |  |  |  |  |  | 1 |
| **P1** |  | 17 | 1 |  | 1 |  |  |  |
| **P2** | 1 |  | 17 |  | 1 |  | 2 |  |
| **PCDK** |  |  |  | 7 | 1 |  |  |  |
| **P3b** |  |  |  | 1 | 68 |  | 1 | 1 |
| **P3a** |  |  |  |  | 3 | 53 |  |  |
| **PU2** |  |  |  |  |  |  | 32 | 9 |
| **N/A** |  |  |  |  |  |  |  |  |

## Census strata: how many of the classifier's files are truly in the cell

| Classifier cell | Files (all checked) | Gold agrees | Precision |
|---|---|---|---|
| S2 x P3a | 39 | 36 | 0.92 |
| S2 x P3b | 55 | 52 | 0.95 |
| S2 x PCDK | 5 | 4 | 0.80 |

Gold S2 x P3a files found in each sampling stratum (sample counts): S2xP3a 36, S3xP3 1

## Prevalence among files with both axes graded

Corrected estimate = sum over sampling strata of N_h x (gold share in stratum h). Census strata are fixed; other strata are resampled within themselves (2000 times). Kept files: 806.

| Cell | Classifier raw | Raw share | Corrected count | Corrected share | 95% CI |
|---|---|---|---|---|---|
| Both axes graded (denominator) | 341 | | 335.4 | | 325 to 345 files |
| S2xP3a | 39 | 11.4% | 39.0 | 11.6% | 10.5% to 13.5% |
| S2xP3b | 55 | 16.1% | 63.5 | 18.9% | 16.4% to 21.8% |
| S2xPCDK | 5 | 1.5% | 5.0 | 1.5% | 1.5% to 1.5% |
| S2xP3any | 99 | 29.0% | 107.5 | 32.0% | 29.1% to 35.5% |
| S0S1 (share of ALL kept files) | 19 | 2.4% | 19.0 | 2.4% | 2.4% to 2.4% |
| S3pxP3a | 2 | 0.6% | 3.0 | 0.9% | 0.0% to 2.7% |
