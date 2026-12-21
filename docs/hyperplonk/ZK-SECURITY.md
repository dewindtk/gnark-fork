# Zero knowledge — construction and security argument

Branch `hyperplonk-whir-zk2`. This document states what the zero-knowledge variant of `backend/hyperplonk` does and argues the security of each step from the papers in `resources/`. `ZK-DESIGN.md` is the earlier exploration; where the two differ, this document describes the code.

Status tags as in `README.md`: **S** statement read, **P** proof read and followed, **T** tested here, **O** our own argument (written below, not reviewed by anyone else).

## 1. Claim and status

Claim: the interactive protocol is honest-verifier zero-knowledge with statistical error at most (2k + 3μ + 6)/|F| plus the hiding error of the salted Merkle trees, where k is the number of codeword positions opened in the first WHIR iteration and 2^μ the number of rows. For k = 2480 and μ = 16 the first term is below 2⁻²⁴¹. After Fiat–Shamir the proof is zero-knowledge in the random-oracle model (step 5).

What supports the claim:

- each mechanism is taken from a published construction (steps 1–3);
- the places where our use differs from the published statement are argued here (lemmas A, B, C and step 4), and every one of those arguments has a test on real proofs;
- the composition (step 4) follows the hybrid structure of the zero-knowledge proof of ePrint 2026/2880 Thm 3.

What does not: nobody else has checked lemmas A–C and step 4. ePrint 2026/2880 and 2026/391 are preprints; 2026/2880 states in its acknowledgements that first drafts of its Lemma 3 and of the proofs of its Thms 1–5 were produced by an AI system and then verified and revised by the authors.

## 2. The construction

Notation: n = 2^μ rows; w is the wire table with columns a, b, c and a fourth column; p = `piop.PadSize(μ)`.

| Randomness | Where | Used for |
|---|---|---|
| R: random rows | rows of a, b, c beyond the circuit's rows; selectors zero, slots fixed by σ; at least one row | step 1 |
| t: the pad, p values | column 3, the rows whose bit reversal is < p (`piop.PadRows`) | step 2 |
| B: n − p values | column 3, all other rows | step 3a |
| M: a uniform polynomial with 4n entries | committed inside the opening (`whir.CommitMask`) | step 3b |
| salts, 32 bytes per leaf | Merkle trees of W and of M | step 3c |

The committed polynomial is W(X, Y₁, Y₂) with W(X, ⟨j⟩) = column j of w, at its natural size of μ + 2 variables. The selectors and s_σ use the same layout. Compared with `ZK-DESIGN.md` §13 there is no extra blinding variable: the blinding sits in column 3, which the circuit does not use. This removes the doubling of every codeword.

What one proof shows the verifier:

| # | Content | Hidden by |
|---|---|---|
| V1 | a(r), b(r), c(r) at the gate point r | step 1 |
| V2 | every message of the two sumcheck-based arguments, as message + pad coordinate | step 2 |
| V3 | W at the out-of-domain points of W and of M, at (r, 1, 1) and at the wiring point q | step 3a |
| V4 | the k codeword values of W in the leaves opened in the first iteration | step 3a |
| V5 | all WHIR messages, the values of M, the opened leaves of M | step 3b |
| V6 | Merkle roots of the trees of W and M, and the multi-proof nodes of the opened positions (a subset of their authentication paths) | step 3c |
| V7 | values of Q, C, S; the value of W on the merged pad constraint | public: computed from the circuit, or from V2 and the verifier's coins |

## 3. The steps

### Step 1 — random rows hide the opened wire values

Mechanism: ePrint 2026/2880, Def. 12 (hiding multilinear extension: the witness is extended by uniform mask values at chosen positions; a point is hiding if the value there is uniform for every witness) and footnote 2 of its §4.1 (the mask positions are unconstrained because every hypercube sum carries a factor that vanishes there). **S**. The paper attributes random padding to [FKR26], which is not in `resources/`.

Our instance: a random row i₀ has zero selectors and its three slots are fixed points of σ, so the gate identity and the wiring identity hold for any values in it. Then

  a(r) = Σ_i eq(r, i)·a_i = eq(r, i₀)·a_{i₀} + (terms without a_{i₀}),

and likewise for b and c with their own entries b_{i₀}, c_{i₀}. If eq(r, i₀) ≠ 0 the three values are independent and uniform. eq(r, i₀) is a product of μ factors r_j or 1 − r_j, so it vanishes with probability at most μ/|F| over r. **O**, immediate. **T**: `piop.TestOpenedValuesAreUniform` (rank on real points with exactly one random row; control without random rows fails).

### Step 2 — the pad hides the sumcheck messages

Mechanism: "commit, blindly interact, prove", ePrint 2026/2880 §3. The prover commits to a pad t together with the witness and sends every message m_i as m_i + t_i. The verifier's checks become constraints on t: affine ones, and one product per layer of the wiring argument, which §3.2 reduces to linear constraints. **S** for §3 and §3.2.

Zero knowledge: for fixed witness, random rows and verifier coins, t ↦ (m_i + t_i)_i is a bijection of F^p, so the masked messages are uniform. This is the one-time-pad step in the proof of Thm 2 of the paper. **P**. **T**: `piop.TestMessagesAreOneTimePadded`, `cbip` tests.

The linear constraints are merged with powers of a challenge ρ into one linear form on W. Its value is minus the constant term, which the verifier computes from V2 and its coins, so opening it reveals nothing.

### Step 3a — zero-knowledge encoding without an extra variable

Mechanism: ePrint 2026/391, Def. 3.16 (t-query zero-knowledge encoding) and Prop. 3.19: the Reed–Solomon code with message length ℓ − t and t random coefficients appended is a perfect t-query zero-knowledge encoding. **S**. The proposition is about coefficients of the codeword polynomial; our randomness is placed in the hypercube table. Lemma A connects the two.

Encoding convention (`whir/rs.go`): the codeword polynomial is Ŵ(x) = W(x, x², x⁴, …), so the monomial Π_{j∈E} X_j has exponent Σ_{j∈E} 2^(j−1). The last two variables carry the exponents 2n and n, hence the monomials containing both are the coefficients 3n … 4n − 1. For a row with bit set b ⊆ {1..μ} write e(b) = Σ_{j∈b} 2^(j−1); as an integer this is the bit reversal of the row index.

**Lemma A (O).** Fix the wire columns and the pad. The map from B (the entries of column 3 in rows with e ≥ p) to the coefficients 3n + p, …, 4n − 1 of Ŵ is an affine bijection, and no other coefficient of Ŵ depends on B.

Proof. The coefficient of the monomial with variable set E is c_E = Σ_{S ⊆ E} (−1)^{|E∖S|}·W(1_S) (Möbius inversion on the hypercube). The entry of column 3 in row b is W(1_S) for S = b ∪ {μ+1, μ+2}. It occurs in c_E only if S ⊆ E, so E contains both last variables, E = b' ∪ {μ+1, μ+2} with b ⊆ b', and c_E is coefficient 3n + e(b'). A superset has a larger or equal integer value, so e(b') ≥ e(b), with equality only for b' = b, where the sign is +1. Ordered by e, the map from the entries with e ≥ p to the coefficients 3n + p, …, 4n − 1 is therefore triangular with unit diagonal, and these entries reach no coefficient below 3n + p. ∎

Consequence: given the wires and the pad, the top n − p coefficients of Ŵ are independent and uniform. This is the encoding of Prop. 3.19 with t = n − p. For s ≤ n − p distinct non-zero points x_i the rows (x_i^(3n+p+c))_c are a Vandermonde matrix with scaled rows, of rank s, so the values of Ŵ there are uniform. This covers V4.

**Lemma B (O).** Let X be the k opened domain points and assume k + 4 ≤ n − p. Over the verifier's coins, the k + 4 values of V3 and V4 are jointly uniform given the wires, the random rows and the pad, except with probability at most (2k + 2μ + 5)/|F|.

Proof. Evaluating W at a point (y, y_{μ+1}, y_{μ+2}) acts on the coefficient 3n + e as y_{μ+1}·y_{μ+2}·Π_{j ∈ bits(e)} y_j. For a domain point or an out-of-domain point x this is x^(3n+e). The rows are: the k points of X, the two out-of-domain points z_W and z_M, the point (r, 1, 1), and q.
(1) z_W and z_M are distinct, non-zero and outside X except with probability (2k + 3)/|F|. Then the first k + 2 rows are independent on the top coefficients (Vandermonde).
(2) The last two coordinates of q are non-zero except with probability 2/|F|.
(3) Substitute r = (x₁, x₁², …) and the row part of q = (x₂, x₂², …) for two further distinct non-zero points x₁, x₂. All k + 4 rows are then Vandermonde rows at distinct non-zero points, and k + 4 ≤ n − p, so some (k+4)-minor is non-zero. That minor is a polynomial in the coordinates of r and of q of total degree at most 2μ (one row is multilinear in r, one in q), and it is not the zero polynomial. By Schwartz–Zippel it vanishes with probability at most 2μ/|F|. The coins r and q are independent of X, z_W, z_M for an honest verifier. ∎

In `ZK-DESIGN.md` §15.2 the corresponding step (group G) was conditional. Here it is proven, because the points at which W is evaluated beyond the gate values reduced from six to two.

The three gate values of V1 act on the top coefficients as zero (their last two coordinates are not both 1), which is why step 1 needs the random rows.

Size condition: n − p ≥ k + 4, enforced by `minRows` (2^12 rows in unique decoding, 2^11 in the Johnson regime).

**T**: `whir.TestBlindedWordStaysHidden` (rank on the blinded entries; control: the same number of uniform entries selected by the first two variables gives rank 103 of 403). `bn254.TestJointRank` on real proofs at full size, columns restricted to B and one random row per wire column:

| Regime | Rows | Codeword values | Other values | Random entries | Rank |
|---|---|---|---|---|---|
| Johnson | 2^11 | 1440 | 7 | 1666 | 1447 of 1447 |
| Johnson | 2^11 | 1440 | 7 | 1666 | 1447 of 1447 |
| Unique decoding | 2^12 | 2480 | 7 | 3663 | 2487 of 2487 |
| Unique decoding | 2^12 | 2464 | 7 | 3663 | 2471 of 2471 |

### Step 3b — the mask polynomial hides the opening protocol

Mechanism: ePrint 2026/391, Construction 7.2 and Lemma 7.3. The prover commits to a uniform codeword g, the verifier sends γ, the prover sends f* = g + γ·f in clear, and the verifier checks f* against the committed words at t positions. If the encoding of f is t-query zero-knowledge the protocol is HVZK; the simulator reads f at the checked positions, simulates g there, and samples f* uniformly subject to consistency. **P** for Lemma 7.3.

Our use: f* is not sent. WHIR is run on the virtual word f* = Σ_j γ^j·f_j + γ^s·M, with M as one more polynomial of the batch (Construction 7.4 of the WHIR paper).

**Lemma C (O).** The verifier's view of our opening is a function of the view of Construction 7.2 and of the verifier's coins.

Proof. After the batching challenge every prover message of WHIR (sumcheck rounds, later oracles and their openings, out-of-domain answers, final polynomial) is computed from f* and the coins alone (`whir.OpenBatchWithMask`). The committed words are read only in the leaves of the first iteration, which are the spot-check positions of 7.2 (a leaf holds 2^k positions, hence k = queries·2^k positions in all). The values of M on the forms follow from f* and the values of the other polynomials, since γ ≠ 0 except with probability 1/|F|. So a simulator can sample f* uniformly, run the honest WHIR prover on it, and set M's values and opened leaves by M = (f* − Σ γ^j·f_j)/γ^s on what is revealed. ∎

Beyond 7.2 our opening reveals every committed polynomial at the mask's out-of-domain point. For W this is one of the values of Lemma B.

Early stopping (PLAN.md, D10) does not change this. The final polynomial f̂_M, now of up to 2^7 values instead of at most 2^(k−1), is still computed from f* and the coins: f̂_M(b) = f̂*(α, b) for the folding challenges α. In 7.2 the verifier sees f* in full, so any number of values of its foldings is covered by the same simulator. What the opening reads of the committed words is unchanged: the queries of the first iteration, t₀ leaves of 2^k positions (`minRows` depends on round 0 only). When only one iteration remains, its queries are the final queries, which are then the first-iteration queries with the same t₀.

**T**: `whir.TestOpeningDependsOnlyOnTheMaskedCombination` (two different polynomials with compensating masks give identical later messages).

### Step 3c — salted leaves hide what is not opened

A Merkle path shows hashes of unopened leaves. Each leaf of the trees of W and of M is hashed with a fresh 256-bit salt, so in the random-oracle model an unopened leaf's hash is independent of its content unless the salt is guessed. This is the leaf salting of the BCS construction (ePrint 2016/116, §7.4 as recorded in `ZK-DESIGN.md`; **S**, not re-read for our tree layout). Openings are Merkle multi-proofs (`whir/merkle.go`): for the opened positions, each tree sends the siblings of the nodes on their paths that are not themselves on a path, once each, in an order fixed by the set of positions, and each repeated position is opened once. Every node sent belongs to the authentication path of an opened position, and which nodes are sent depends on the positions only, which are public coins; so the verifier sees a subset of what individual paths showed, and the argument above applies unchanged. The trees of the later WHIR oracles are not salted: they are functions of f*. The setup tree is public. **T**: `whir.TestSaltedLeaves`, `bn254.TestRotateAndSalt`; `whir.TestMultiPathMatchesPaths` (every node sent lies on an opened position's path).

### Step 3d — precomputed masks (optional)

A proving key may hold a pool of masks M sampled and committed in advance (`ProvingKey.PrecomputeMasks`, `ProvingKey.RefillMasks`; `backend/hyperplonk/bn254/maskpool.go`). Steps 3b and 3c use only that M and its salts are uniform, independent of the witness, of the transcript and of every other mask, and used in one proof. A pooled mask is drawn from the same source (`internal/rnd`) in the same way as a fresh one, before the witness and the transcript exist; when it was drawn does not enter the argument. It is taken out of the pool under a lock before use and never put back, so no two proofs receive the same mask. Each pooled mask carries the digest of the verifying key it was made for, which fixes the WHIR parameters; a mask whose digest differs from the key's is dropped, not used. Proof format, proof distribution and verifier are unchanged. Without a pool the prover samples a fresh mask per proof, as before. A pooled mask must be kept as secret as the witness until it is used. Keys without zero knowledge ignore the pool. **T**: `bn254.TestMaskPoolSingleUse`, `TestMaskPoolConcurrent` (under `-race`), `TestMaskPoolOtherKey`.

### Step 4 — composition (O)

Fix a witness and the verifier's coins. The view is built in this order:

1. V2 = t + m(wires, R, coins) is uniform, by t (step 2).
2. Given wires, R, t: V3 and V4 are uniform, by B (lemma B).
3. V1 is a function of wires and R only, and uniform over R (step 1). The conditional distributions in 1 and 2 do not depend on R, so (V1, V2, V3, V4) is jointly uniform.
4. Given all of the above, f* is uniform, by M; V5 is a function of f*, the revealed values and the coins (lemma C).
5. V6 is simulated in the random-oracle model (step 3c). V7 is public.

The simulator samples V1–V4 uniformly, sets the value of the pad constraint to the constant the verifier expects, samples f*, and runs the honest WHIR prover. No algebraic relation ties V1–V4 together without t, because every check of the verifier that involves them is a constraint on the committed pad.

This is the hybrid sequence of the zero-knowledge proof of ePrint 2026/2880 Thm 3 (**P**): commitment transcript simulated, masked messages replaced by uniform values, revealed evaluation replaced by a uniform value. Three differences from the statement of that theorem remain, each covered above and not by the theorem:

| Difference | Covered by |
|---|---|
| The witness and the pad share one commitment and one opening; Thm 3 has two schemes. | Steps 1–3 are argued jointly; the two commitment hybrids become one. |
| The selectors and s_σ are committed at setup and opened in the same batch; the paper's Def. 11 has no preprocessing. | They are public: the simulator computes their values and leaves itself. |
| The opening reveals values of W that are not part of its statement (V3, V4). | Lemma B. |

Error: μ/|F| (step 1) + (2k + 2μ + 5)/|F| (lemma B) + 1/|F| (γ = 0) = (2k + 3μ + 6)/|F|, plus the salt term.

### Step 5 — Fiat–Shamir

ePrint 2019/834, Thm 8.6, item 3: the BCS transformation of an honest-verifier zero-knowledge IOP is statistically zero-knowledge. **S**; its proof refers to BCS (ePrint 2016/116). Our transcript is a hash chain; its comparison with the BCS transformation is in `THEORY.md` (S16, **O**). The prover's randomness comes from `crypto/rand` through `internal/rnd`; a proof must never reuse it.

### Step 6 — soundness is not weakened

| Change | Why soundness holds | Basis |
|---|---|---|
| Messages masked by the pad | For a fixed pad, masking is a bijection on transcripts that leaves the verifier's messages untouched, so the round-by-round soundness of the unmasked protocol carries over. | ePrint 2026/2880 Lemma 3, **P** |
| Products reduced to linear constraints | Error ≤ (2m − 1)/(|F| − m) for m products. | ePrint 2026/2880 §3.2, **S**; `cbip` tests |
| Constraints merged with ρ | Error ≤ (number of constraints − 1)/|F|. | Schwartz–Zippel |
| Mask polynomial in the batch | It is one more committed polynomial in the batched test; `whir.Params.Check` covers up to 16 polynomials and 64 constraints. | WHIR Thm 7.5, **P** |
| Random rows, column 3, rotated layout | Random rows have zero selectors and are fixed by σ; column 3 is fixed by σ and no gate reads it; the rotation renames variables. The relation proven is the circuit's. | — |

**T**: the circuit suite (31 circuits, both regimes), the cheating provers with the rejecting check recorded, tampered proofs, the mutation checks listed in `PLAN.md`.

## 4. What remains open

1. Lemmas A, B, C and step 4 are ours and unreviewed. They are short, and each has a test on real proofs, but a test at four proofs is not a proof.
2. Step 4 is written for the interactive oracle protocol. It has not been written in the programmable-random-oracle form of ePrint 2026/2880 Def. 7.
3. BCS §7.4 and the proof of ePrint 2019/834 Thm 8.6 were not read; the hash-chain comparison (S16) is ours.
4. Not zero-knowledge against a malicious verifier in the interactive protocol. Fiat–Shamir removes the interaction.
5. Side channels (timing, memory) are out of scope.

## 5. Cost

Chain-of-squarings circuit, laptop (11 cores), median of 3 runs, same run for all rows of the table.

| Rows | System | Prove | Verify | Proof |
|---|---|---|---|---|
| 2^16 | PLONK, KZG | 515 ms | 1.2 ms | 0.5 KiB |
| 2^16 | plonkfri (zero-knowledge) | 2121 ms | 4.1 ms | 990 KiB |
| 2^16 | hyperplonk without ZK, unique decoding (branch `hyperplonk-whir`, earlier run) | 290 ms | 7.5 ms | 887 KiB |
| 2^16 | hyperplonk with ZK, unique decoding | 450 ms | 18.8 ms | 1059 KiB |
| 2^16 | hyperplonk with ZK, Johnson | 417 ms | 14.5 ms | 497 KiB |

Zero knowledge costs about 1.6× prover time, 2.5× verifier time and 19 % proof size (25 % in the Johnson regime). The prover's extra work is the encoding and Merkle tree of M; its randomness is drawn first and its commitment is computed concurrently with the PIOP. The verifier's extra work is the affine maps of the pad; it has not been optimised. Circuits below 2^12 rows (2^11 in the Johnson regime) are padded to that size.
