# Stage 1: agreement between the two coders

Items: 220. Bootstrap: 2000 resamples of items, seed 20261130.

Kappa here is computed on the stratified sample as drawn, unweighted.

## Inter-coder agreement (coder A vs coder B)

| Measure | n | Agreement | Cohen's kappa | 95% CI |
|---|---|---|---|---|
| Trust, v3 codes | 220 | 0.95 | 0.91 | 0.86 to 0.95 |
| Trust, v2 codes (S3p+S3r = S3) | 220 | 0.95 | 0.91 | 0.86 to 0.95 |
| Breadth, v3 codes, all items | 220 | 0.89 | 0.86 | 0.80 to 0.91 |
| Breadth, v3 codes, items neither coder marked U3 | 210 | 0.89 | 0.86 | 0.80 to 0.91 |
| Breadth, v2 codes (P3a+P3b+PCDK = P3), same items | 210 | 0.92 | 0.86 | 0.80 to 0.92 |
| Headline cell S2 x P3a (yes/no) | 220 | 0.97 | 0.90 | 0.82 to 0.97 |

Items marked unsure: coder A 1, coder B 1.

## Confusion matrices (rows coder A, columns coder B)

| A \ B | S0 | S1 | S2 | S3p | S3r | S4 | U1 | U3 |
|---|---|---|---|---|---|---|---|---|
| **S0** | 3 |  |  |  | 1 |  |  |  |
| **S1** |  | 14 |  |  |  |  |  |  |
| **S2** |  |  | 130 |  | 1 |  | 2 |  |
| **S3p** |  |  |  | 2 |  |  |  |  |
| **S3r** |  |  | 2 |  | 21 |  |  |  |
| **S4** | 1 |  | 1 |  |  | 20 |  |  |
| **U1** |  |  |  |  | 1 | 1 | 10 |  |
| **U3** |  |  |  |  |  | 1 | 1 | 8 |

| A \ B | P0 | P1 | P2 | PCDK | P3b | P3a | PU2 | N/A |
|---|---|---|---|---|---|---|---|---|
| **P0** | 3 |  |  |  |  |  | 1 |  |
| **P1** |  | 14 |  |  | 1 |  | 3 |  |
| **P2** | 1 |  | 16 |  |  |  | 3 |  |
| **PCDK** |  |  |  | 6 | 2 |  |  |  |
| **P3b** |  |  | 2 | 2 | 64 | 1 | 1 |  |
| **P3a** |  |  |  |  | 2 | 52 | 1 |  |
| **PU2** |  | 1 |  |  | 2 |  | 32 |  |
| **N/A** |  |  |  |  |  |  | 2 | 8 |

## Adjudication

32 of 220 items need adjudication (trust 12, breadth 25).
Fill gold_trust and gold_breadth for rows marked disagree in adjudication.csv.
