// Copyright 2020-2026 Consensys Software Inc.
// Licensed under the Apache License, Version 2.0. See the LICENSE file for details.

package zkexp

import (
	"fmt"
	"math/big"
	"sort"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/fft"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"
)

// rank of a matrix over the bn254 scalar field (Gaussian elimination).
func rank(m [][]fr.Element) int {
	rows := make([][]fr.Element, len(m))
	for i := range m {
		rows[i] = append([]fr.Element(nil), m[i]...)
	}
	r := 0
	for col := 0; r < len(rows) && col < len(rows[0]); col++ {
		piv := -1
		for i := r; i < len(rows); i++ {
			if !rows[i][col].IsZero() {
				piv = i
				break
			}
		}
		if piv < 0 {
			continue
		}
		rows[r], rows[piv] = rows[piv], rows[r]
		var inv fr.Element
		inv.Inverse(&rows[r][col])
		for i := r + 1; i < len(rows); i++ {
			if rows[i][col].IsZero() {
				continue
			}
			var f, t fr.Element
			f.Mul(&rows[i][col], &inv)
			for j := col; j < len(rows[0]); j++ {
				t.Mul(&f, &rows[r][j])
				rows[i][j].Sub(&rows[i][j], &t)
			}
		}
		r++
	}
	return r
}

func pow(z fr.Element, m int) []fr.Element {
	p := make([]fr.Element, m)
	for i := range p {
		p[i] = z
		z.Square(&z)
	}
	return p
}

// eqRow returns the vector (eq(b, point))_b: the coefficients with which the
// table entries enter the evaluation of the multilinear polynomial at point.
func eqRow(point []fr.Element) []fr.Element {
	row := make(polynomial.MultiLin, 1<<len(point))
	row[0].SetOne()
	row.Eq(point)
	return row
}

// Experiment 1. Where can the blinding randomness of a codeword sit?
//
// A codeword value is f(x) = f̂(x, x², x⁴, …), a linear function of the table
// of f̂. One Merkle leaf reveals the 2^k values on a coset {x·ζ^j}. Take the
// table as [real half | random half] along one variable and ask: what is the
// rank of the map (random half) → (revealed values)? Full rank (= number of
// revealed values) means the revealed values are uniform whatever the real
// half is; anything less means some combination of them depends on the real
// half only, i.e. leaks.
func TestBlindingPosition(t *testing.T) {
	const m, logDomain, k, nbLeaves = 8, 11, 4, 6
	gen, _ := fft.Generator(1 << logDomain)
	var positions []fr.Element
	for leaf := range nbLeaves {
		for j := range 1 << k {
			var x fr.Element
			x.Exp(gen, big.NewInt(int64(leaf*7+1+j*(1<<(logDomain-k)))))
			positions = append(positions, x)
		}
	}
	revealed := len(positions) // 96 values, random half has 128 entries

	for _, tc := range []struct {
		name      string
		randomVar int // index of the variable whose "1" half is random
		wantFull  bool
	}{
		{"first variable (lowest power; our current padding)", 0, false},
		{"last variable (highest power; ZK encoding of ePrint 2026/391 Prop. 3.19)", m - 1, true},
	} {
		var mat [][]fr.Element
		for _, x := range positions {
			row := eqRow(pow(x, m))
			// keep the columns of the random half: table indices whose bit
			// for variable randomVar is 1 (variable i is bit m−1−i)
			var sub []fr.Element
			for b := range row {
				if b>>(m-1-tc.randomVar)&1 == 1 {
					sub = append(sub, row[b])
				}
			}
			mat = append(mat, sub)
		}
		r := rank(mat)
		t.Logf("%s: %d values revealed, rank %d", tc.name, revealed, r)
		if (r == revealed) != tc.wantFull {
			t.Fatalf("%s: rank %d of %d, expected full=%v", tc.name, r, revealed, tc.wantFull)
		}
		if !tc.wantFull && r != revealed/2 {
			t.Fatalf("expected exactly half rank (the sums f(x)+f(−x) are unprotected), got %d", r)
		}
	}
}

// Experiment 2. Random rows hide evaluations.
//
// The PIOP opens the wire polynomial w (μ+2 variables: two column bits, then
// the row) at (0,0,r), (0,1,r), (1,0,r) and at r'. If some rows hold random
// values (selectors zero, slots fixed by σ), each opened value is a linear
// function of them. Full rank 4 of that map means the four values are
// uniform and independent of the real wires. The fourth column is free in
// every row.
func TestRandomRowsHideEvaluations(t *testing.T) {
	const mu = 5
	n := 1 << mu
	point := func(k int) []fr.Element {
		p := make([]fr.Element, k)
		for i := range p {
			p[i].MustSetRandom()
		}
		return p
	}
	r, rPrime := point(mu), point(mu+2)
	var zero, one fr.Element
	one.SetOne()
	points := [][]fr.Element{
		append([]fr.Element{zero, zero}, r...),
		append([]fr.Element{zero, one}, r...),
		append([]fr.Element{one, zero}, r...),
		rPrime,
	}
	for _, tc := range []struct {
		name       string
		randomRows int
		padColumn  bool
		want       int
	}{
		{"no random slot", 0, false, 0},
		{"1 random row in a, b, c", 1, false, 3},
		{"2 random rows in a, b, c", 2, false, 4},
		{"1 random row and the free fourth column", 1, true, 4},
	} {
		// random slots: the last randomRows rows of columns 0..2, and
		// optionally all of column 3
		var slots []int
		for col := range 3 {
			for i := range tc.randomRows {
				slots = append(slots, col*n+n-1-i)
			}
		}
		if tc.padColumn {
			for i := range n {
				slots = append(slots, 3*n+i)
			}
		}
		var mat [][]fr.Element
		for _, p := range points {
			row := eqRow(p)
			sub := make([]fr.Element, len(slots))
			for j, s := range slots {
				sub[j] = row[s]
			}
			mat = append(mat, sub)
		}
		got := 0
		if len(slots) > 0 {
			got = rank(mat)
		}
		t.Logf("%-42s rank %d of 4", tc.name, got)
		if got != tc.want {
			t.Fatalf("%s: rank %d, want %d", tc.name, got, tc.want)
		}
	}
}

// Experiment 3. The zero-knowledge sumcheck (Libra; HyperPlonk Lemma A.2),
// checked exactly on a small field.
//
// The prover adds ρ·g to the summand f, for a random g(x) = c₀ + Σᵢ cᵢ·xᵢ, and
// reveals G = Σ g and, at the end, g(r). Claim: for fixed verifier
// randomness, the prover's messages depend on f only through its sum H and
// its value f(r). Test: for two different f with the same H and the same
// f(r), the multiset of transcripts over all masks is identical.
func TestModelZKSumcheck(t *testing.T) {
	const p = 7
	add := func(a, b int) int { return (a + b) % p }
	mul := func(a, b int) int { return a * b % p }
	// f, g multilinear in 2 variables, tables indexed [x1*2 + x2]
	eval := func(tab [4]int, x1, x2 int) int {
		lo := add(tab[0], mul(x1, add(tab[2], p-tab[0])))
		hi := add(tab[1], mul(x1, add(tab[3], p-tab[1])))
		return add(lo, mul(x2, add(hi, p-lo)))
	}
	transcripts := func(f [4]int, rho, r1, r2 int) []string {
		var out []string
		for c0 := range p {
			for c1 := range p {
				for c2 := range p {
					g := [4]int{c0, add(c0, c2), add(c0, c1), add(c0, add(c1, c2))}
					var h [4]int // f + ρ·g
					G := 0
					for i := range h {
						h[i] = add(f[i], mul(rho, g[i]))
						G = add(G, g[i])
					}
					// round 1: s₁(X) = Σ_{x2} h(X, x2), sent as s₁(0), s₁(1)
					s10, s11 := add(h[0], h[1]), add(h[2], h[3])
					// round 2: s₂(X) = h(r1, X)
					s20, s21 := eval(h, r1, 0), eval(h, r1, 1)
					out = append(out, fmt.Sprint(G, s10, s11, s20, s21, eval(g, r1, r2)))
				}
			}
		}
		sort.Strings(out)
		return out
	}
	f := [4]int{3, 1, 4, 1}
	checked := 0
	for rho := 1; rho < p; rho++ {
		for r1 := range p {
			for r2 := range p {
				// f' = f + δ with Σ δ = 0 and δ(r1, r2) = 0: solve for two
				// entries of δ after fixing the other two
				for d0 := 1; d0 < 3; d0++ {
					for d1 := range 2 {
						found := false
						for d2 := 0; d2 < p && !found; d2++ {
							d3 := (4*p - d0 - d1 - d2) % p
							delta := [4]int{d0, d1, d2, d3}
							if eval(delta, r1, r2) != 0 {
								continue
							}
							found = true
							var f2 [4]int
							for i := range f2 {
								f2[i] = add(f[i], delta[i])
							}
							a, b := transcripts(f, rho, r1, r2), transcripts(f2, rho, r1, r2)
							for i := range a {
								if a[i] != b[i] {
									t.Fatalf("ρ=%d r=(%d,%d) δ=%v: transcript distributions differ", rho, r1, r2, delta)
								}
							}
							checked++
						}
					}
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("no pair of polynomials was compared")
	}
	t.Logf("%d pairs (f, f') with equal sum and equal value at r: identical transcript distributions over all %d masks", checked, p*p*p)

	// Control: without the mask the transcripts of such f and f' differ.
	plain := func(f [4]int, r1 int) string {
		return fmt.Sprint(add(f[0], f[1]), add(f[2], f[3]), eval(f, r1, 0), eval(f, r1, 1))
	}
	f2 := [4]int{4, 0, 3, 2} // same sum 9 ≡ 2 as f
	if plain(f, 2) == plain(f2, 2) {
		t.Fatal("control: unmasked transcripts should differ")
	}
}
