package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"p2p-backup/internal/rpc"
)

func TestParseBandwidthLimit(t *testing.T) {
	cases := []struct {
		raw     string
		want    int64
		wantErr bool
	}{
		{"", 0, false},
		{"0", 0, false},
		{"0M", 0, false},
		{"500", 500 * 1024, false},
		{"500K", 500 * 1024, false},
		{"500KB/s", 500 * 1024, false},
		{"500KiB/s", 500 * 1024, false},
		{"5M", 5 * 1024 * 1024, false},
		{"2.5MiB/s", int64(2.5 * 1024 * 1024), false},
		{"1G", 1024 * 1024 * 1024, false},
		{"4096B", 4096, false},
		{"10Mbps", 1_250_000, false},
		{"800kbps", 100_000, false},
		{"1Gbit/s", 125_000_000, false},
		{"-10", 0, true},
		{"-5M", 0, true},
		{"abc", 0, true},
		{"10foo", 0, true},
	}

	for _, tc := range cases {
		got, err := ParseBandwidthLimit(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseBandwidthLimit(%q): expected error, got %d", tc.raw, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseBandwidthLimit(%q): unexpected error: %v", tc.raw, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseBandwidthLimit(%q) = %d, want %d", tc.raw, got, tc.want)
		}
	}
}

func TestThrottledStreamLargeBufferAndConcurrency(t *testing.T) {
	// 1. Writing a 2 MiB slice in ONE Write() call through a 4 MiB/s limiter
	//    (burst <= 256 KiB << 2 MiB) must slice cleanly without WaitN burst errors.
	payload := bytes.Repeat([]byte("T"), 2*1024*1024)
	upLim := NewBandwidthLimiter(4 * 1024 * 1024)
	if upLim == nil {
		t.Fatal("expected non-nil upload limiter")
	}

	var dst bytes.Buffer
	refreshCalls := 0
	rw := WrapStreamReadWriter(context.Background(), &dst, upLim, nil, func() {
		refreshCalls++
	})

	start := time.Now()
	n, err := rw.Write(payload)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("throttled 2 MiB Write failed: %v", err)
	}
	if n != len(payload) || dst.Len() != len(payload) {
		t.Fatalf("wrote %d bytes (buf=%d), want %d", n, dst.Len(), len(payload))
	}
	if refreshCalls < 8 {
		t.Fatalf("expected per-step deadline refreshes during 2 MiB write, got %d", refreshCalls)
	}
	// 2 MiB minus <= 256 KiB initial burst at 4 MiB/s takes ~437ms.
	if elapsed < 300*time.Millisecond {
		t.Fatalf("2 MiB write at 4 MiB/s completed too quickly (%v); limiter did not pace", elapsed)
	}

	// 2. Concurrent download pacing across 4 goroutines sharing one 2 MiB/s limiter
	//    reading 1 MiB total (256 KiB per worker) must cap aggregate rate.
	downLim := NewBandwidthLimiter(2 * 1024 * 1024)
	const workers = 4
	const perWorker = 256 * 1024
	chunk := bytes.Repeat([]byte("R"), perWorker)

	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	dlStart := time.Now()
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			src := bytes.NewBuffer(append([]byte(nil), chunk...))
			trw := WrapStreamReadWriter(context.Background(), src, nil, downLim, nil)
			buf := make([]byte, perWorker)
			if _, rErr := io.ReadFull(trw, buf); rErr != nil {
				errCh <- rErr
				return
			}
			if !bytes.Equal(buf, chunk) {
				errCh <- errors.New("corrupted throttled read payload")
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent throttled read error: %v", err)
	}
	dlElapsed := time.Since(dlStart)
	// 1 MiB minus <= 200 KiB burst at 2 MiB/s takes ~400ms.
	if dlElapsed < 280*time.Millisecond {
		t.Fatalf("4-worker 1 MiB read at 2 MiB/s completed too quickly (%v)", dlElapsed)
	}

	// 3. Context cancellation aborts WaitN immediately.
	slowUp := NewBandwidthLimiter(4 * 1024) // 4 KiB/s
	cancelCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	trwCancel := WrapStreamReadWriter(cancelCtx, &bytes.Buffer{}, slowUp, nil, nil)
	if _, err := trwCancel.Write(make([]byte, 64*1024)); err == nil {
		t.Fatal("expected canceled context to abort throttled write")
	}
}

func TestUploadBatchTimeoutScalesWithThrottle(t *testing.T) {
	u := &Uploader{
		NumWorkers:             2,
		UploadLimitBytesPerSec: 100 * 1024, // 100 KiB/s across 2 workers -> 25 KiB/s conservative floor
	}
	// 40 MiB batch (10 x 4 MiB chunks)
	items := make([]rpc.ItemData, 10)
	for i := range items {
		items[i].Data = make([]byte, 4*1024*1024)
	}
	got := u.uploadBatchTimeout(items)
	if got < 15*time.Minute {
		t.Fatalf("expected scaled upload batch timeout >= 15m for 40 MiB at 100 KiB/s, got %v", got)
	}
}
