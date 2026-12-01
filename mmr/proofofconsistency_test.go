package mmr

import (
	"crypto/sha256"
	"fmt"
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIndexConsistencyProof(t *testing.T) {

	hasher := sha256.New()
	store := NewGeneratedTestDB(t, 63)

	type args struct {
		mmrSizeA uint64
		mmrSizeB uint64
	}
	tests := []struct {
		name         string
		args         args
		wantProof    ConsistencyProof
		wantPeaksA   [][]byte
		wantPeaksB   [][]byte
		wantProofErr bool
		wantVerify   bool
	}{
		{
			name: "11 to 18",
			args: args{
				mmrSizeA: 11,
				mmrSizeB: 18,
			},
			wantProof: ConsistencyProof{
				MMRSizeA: 11,
				MMRSizeB: 18,
				Path: [][][]byte{
					{
						// 6 in 18
						store.mustGet(13),
					},
					// 9 in 18
					{
						store.mustGet(12),
						store.mustGet(6),
					},
					// 10 in 18
					{
						store.mustGet(11),
						store.mustGet(9),
						store.mustGet(6),
					},
				},
			},
			wantPeaksA: [][]byte{
				store.mustGet(6),
				store.mustGet(9),
				store.mustGet(10),
			},
			wantPeaksB: [][]byte{
				store.mustGet(14),
				store.mustGet(17),
			},
			wantProofErr: false,
			wantVerify:   true,
		},
		{
			name: "7 to 15",
			args: args{
				mmrSizeA: 7,
				mmrSizeB: 15,
			},
			wantProof:    ConsistencyProof{},
			wantProofErr: false,
			wantVerify:   true,
		},
		{
			name: "7 to 63",
			args: args{
				mmrSizeA: 7,
				mmrSizeB: 63,
			},
			wantProof:    ConsistencyProof{},
			wantProofErr: false,
			wantVerify:   true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := IndexConsistencyProof(store, tt.args.mmrSizeA-1, tt.args.mmrSizeB-1)
			if (err != nil) != tt.wantProofErr {
				t.Errorf("IndexConsistencyProof() error = %v, wantErr %v", err, tt.wantProofErr)
				return
			}

			if tt.wantProof.Path != nil {
				fmt.Printf("Path: expect: %s\n", proofPathsStringer(tt.wantProof.Path, ", "))
				fmt.Printf("Path: got   : %s\n", proofPathsStringer(got.Path, ", "))
			}

			if tt.wantProof.MMRSizeA != 0 && tt.wantProof.MMRSizeA != got.MMRSizeA {
				t.Errorf(
					"IndexConsistencyProof(), want MMRSizeA %d, got %d",
					tt.wantProof.MMRSizeA, got.MMRSizeA)
			}
			if tt.wantProof.MMRSizeB != 0 && tt.wantProof.MMRSizeB != got.MMRSizeB {
				t.Errorf(
					"IndexConsistencyProof(), want MMRSizeB %d, got %d",
					tt.wantProof.MMRSizeB, got.MMRSizeB)
			}
			if tt.wantProof.Path != nil && !reflect.DeepEqual(got.Path, tt.wantProof.Path) {
				t.Errorf("IndexConsistencyProof(), want %v, got %v", tt.wantProof.Path, got.Path)
			}

			peakHashesA, err := PeakHashes(store, got.MMRSizeA-1)
			if tt.wantPeaksA != nil {
				require.NoError(t, err)
				fmt.Printf("peakHashesA expect: %s\n", proofPathStringer(peakHashesA, ", "))
				fmt.Printf("peakHashesA got   : %s\n", proofPathStringer(peakHashesA, ", "))
				assert.Equal(t, peakHashesA, tt.wantPeaksA)
			}
			peakHashesB, err := PeakHashes(store, got.MMRSizeB-1)
			if tt.wantPeaksB != nil {
				require.NoError(t, err)
				fmt.Printf("peakHashesB expect: %s\n", proofPathStringer(peakHashesB, ", "))
				fmt.Printf("peakHashesB got   : %s\n", proofPathStringer(peakHashesB, ", "))
				assert.Equal(t, peakHashesB, tt.wantPeaksB)
			}

			// If the passing test doesn't produce a valid proof then we are done.
			if tt.wantProofErr == true {
				return
			}

			verified, _ /*peaksB*/, err := VerifyConsistency(hasher, got, peakHashesA, peakHashesB)
			require.NoError(t, err)
			if tt.wantVerify != verified {
				t.Errorf("VerifyConsistency() = %v, expected %v", tt.wantVerify, verified)
			}
		})
	}
}
