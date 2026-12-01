package mmr

import (
	"testing"
)

type testStoreProver interface {
	indexStoreGetter
	Next() uint64
}

func TestLeftPosForHeight(t *testing.T) {
	type args struct {
		height uint64
	}
	tests := []struct {
		name string
		args args
		want uint64
	}{
		{"zero", args{0}, 0},
		{"one", args{1}, 2},
		{"two", args{2}, 6},
		{"three", args{3}, 14},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := LeftPosForHeight(tt.args.height); got != tt.want {
				t.Errorf("LeftPosForHeight() = %v, want %v", got, tt.want)
			}
		})
	}
}
