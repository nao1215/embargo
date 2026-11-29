package detect

import "testing"

func TestValidITINGroupIntervalEdges(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		value string
		want  bool
	}{
		{"900500000", true},
		{"900650000", true},
		{"900700000", true},
		{"900880000", true},
		{"900900000", true},
		{"900920000", true},
		{"900940000", true},
		{"900990000", true},
		{"900490000", false},
		{"900660000", false},
		{"900690000", false},
		{"900890000", false},
		{"900930000", false},
		{"800500000", false},
	} {
		t.Run(tc.value, func(t *testing.T) {
			t.Parallel()
			if got := validITIN(tc.value); got != tc.want {
				t.Errorf("validITIN(%q) = %v, want %v", tc.value, got, tc.want)
			}
		})
	}
}

func TestCountryMod11ResidueBelowTwoIsZero(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		value string
		want  int
	}{
		// The weighted sums are 0, 11 and 2 times the digit: 0, 0, 2 and 4.
		{"residue 0 checks as zero", "0", 0},
		{"residue 2 checks as nine", "1", 9},
		{"residue 4 checks as seven", "2", 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := countryMod11(tc.value, 6); got != tc.want {
				t.Errorf("countryMod11(%q, 6) = %d, want %d", tc.value, got, tc.want)
			}
		})
	}
}

func TestCountryValueChecks(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		valid func(string) bool
		value string
		want  bool
	}{
		{"NINO with an allowed prefix is accepted", validNINO, "AB123456C", true},
		{"NINO with O as the second prefix letter is rejected", validNINO, "AO123456C", false},
		{"NINO with a forbidden first letter is rejected", validNINO, "DB123456C", false},
		{"NINO with a suffix after D is rejected", validNINO, "AB123456E", false},
		{"NINO with a reserved prefix is rejected", validNINO, "BG123456A", false},
		{"India PAN with a person holder letter is accepted", validIndiaPAN, "ATTPE9054P", true},
		{"India PAN with an all-zero serial is rejected", validIndiaPAN, "ATTPE0000P", false},
		{"India PAN with an unknown holder letter is rejected", validIndiaPAN, "ATTZE9054P", false},
		{"numeric CNPJ with both check digits is accepted", validCNPJ, "40771605520366", true},
		{"alphanumeric CNPJ with both check digits is accepted", validCNPJ, "12ABC34501DE35", true},
		{"CNPJ with a wrong first check digit is rejected", validCNPJ, "40771605520376", false},
		{"CNPJ with a wrong second check digit is rejected", validCNPJ, "40771605520367", false},
		{"CNPJ of one repeated digit is rejected", validCNPJ, "00000000000000", false},
		{"China resident ID with its check character is accepted", validChinaID, "510104199602017742", true},
		{"China resident ID with a wrong check character is rejected", validChinaID, "510104199602017743", false},
		{"China resident ID with an unknown region is rejected", validChinaID, "990104199602017742", false},
		{"China resident ID with a zero sequence is rejected", validChinaID, "510104199602010002", false},
		{"China resident ID with an impossible birth date is rejected", validChinaID, "510104199602307742", false},
		{"calendar date is accepted", countryDate, "19960201", true},
		{"day past the month end is rejected", countryDate, "19960230", false},
		{"year zero is rejected", countryDate, "00000101", false},
		{"RRN century digit 1 is a twentieth-century date", validRRNDate, "2203291", true},
		{"RRN century digit 3 is a twenty-first-century date", validRRNDate, "2203293", true},
		{"RRN century digit 9 is a nineteenth-century date", validRRNDate, "2203299", true},
		{"RRN century digit 1 rejects February 29 of 1922", validRRNDate, "2202291", false},
		{"RRN century digit 5 is rejected", validRRNDate, "2203295", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := tc.valid(tc.value); got != tc.want {
				t.Errorf("check(%q) = %v, want %v", tc.value, got, tc.want)
			}
		})
	}
}
