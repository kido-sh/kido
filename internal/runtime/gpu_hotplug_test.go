package runtime

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestGPUHotplugAttachListDetachAndDormantForkability(t *testing.T) {
	home, err := os.MkdirTemp("/tmp", "kido-gpu-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}

	// Container booted with --gpu; starts with 1 active GPU, then hot-attaches a 2nd,
	// then detaches both back to 0 (dormant) and becomes snapshot/fork eligible.
	ctr := makeFakeContainer(t, rt, "0000000000aa", "gpu-hotplug-vm", backendKVM, true, true)
	ctrDir := rt.dir(ctr.ID)

	var mu sync.Mutex
	epoch := uint64(1)
	slots := map[uint32]GPUDeviceInfo{
		0: {
			SlotID:           0,
			Generation:       1,
			State:            "online",
			Spec:             "local",
			Name:             "Kido Virtual GPU",
			BAR4Offset:       0,
			BAR4Size:         512 << 20,
			PrivateVRAMBytes: 64 << 30,
			LeaseMinNS:       5_000_000,
			DMACoherent:      true,
		},
	}
	rateLimited := false

	stop := startMockControlSock(t, ctrDir, func(cmd string) string {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case cmd == "GPU_LS":
			out := make([]GPUDeviceInfo, 0, len(slots))
			for _, d := range slots {
				out = append(out, d)
			}
			b, _ := json.Marshal(out)
			return "OK " + string(b)

		case strings.HasPrefix(cmd, "GPU_ATTACH "):
			if rateLimited {
				return "ERR EBUSY: GPU hotplug rate limit exceeded"
			}
			var req map[string]any
			if err := json.Unmarshal([]byte(strings.TrimPrefix(cmd, "GPU_ATTACH ")), &req); err != nil {
				return "ERR invalid json"
			}
			slotID := uint32(1)
			if v, ok := req["slot_id"].(float64); ok {
				slotID = uint32(v)
			}
			spec, _ := req["spec"].(string)
			mode, _ := req["mode"].(string)
			if mode == "" {
				mode = "graphics"
			}
			maxFam, _ := req["max_family"].(string)
			if maxFam == "" {
				maxFam = "apple10"
			}
			maxMetal := "metal4"
			if mm, ok := req["max_metal"].(float64); ok && int(mm) == 3 {
				maxMetal = "metal3"
			}
			epoch++
			dev := GPUDeviceInfo{
				SlotID:           slotID,
				Generation:       uint32(epoch),
				State:            "online",
				Spec:             spec,
				Name:             "PB-Cluster-GPU",
				Mode:             mode,
				MetalAPI:         maxMetal,
				Family:           maxFam,
				Features:         KMTLFeatUnifiedMemory | KMTLFeatMultiDevice,
				GPUFamilyMask:    KMTLFamApple7 | KMTLFamMetal3,
				BAR4Offset:       512 << 20,
				BAR4Size:         1 << 30,
				PrivateVRAMBytes: 2 << 50, // 2 PiB
				LeaseMinNS:       5_000_000,
			}
			slots[slotID] = dev
			res := GPUAttachResult{
				SlotID:           dev.SlotID,
				Generation:       dev.Generation,
				State:            dev.State,
				Spec:             dev.Spec,
				Name:             dev.Name,
				Mode:             dev.Mode,
				MetalAPI:         dev.MetalAPI,
				Family:           dev.Family,
				Features:         dev.Features,
				GPUFamilyMask:    dev.GPUFamilyMask,
				BAR4Offset:       dev.BAR4Offset,
				BAR4Size:         dev.BAR4Size,
				PrivateVRAMBytes: dev.PrivateVRAMBytes,
				TopologyEpoch:    epoch,
			}
			b, _ := json.Marshal(res)
			return "OK " + string(b)

		case strings.HasPrefix(cmd, "GPU_DETACH "):
			var req struct {
				SlotID *uint32 `json:"slot_id"`
				Dev    string  `json:"dev"`
				Force  bool    `json:"force"`
			}
			if err := json.Unmarshal([]byte(strings.TrimPrefix(cmd, "GPU_DETACH ")), &req); err != nil {
				return "ERR invalid json"
			}
			if req.SlotID == nil {
				return "ERR missing slot_id"
			}
			d, ok := slots[*req.SlotID]
			if !ok {
				return "ERR ENOENT: GPU slot not attached"
			}
			delete(slots, *req.SlotID)
			epoch++
			res := GPUDetachResult{
				SlotID:          d.SlotID,
				Generation:      d.Generation,
				Forced:          req.Force,
				ZeroizedBytes:   d.BAR4Size,
				GPUBlitExecuted: true,
				TopologyEpoch:   epoch,
				ActiveDevices:   uint32(len(slots)),
			}
			b, _ := json.Marshal(res)
			return "OK " + string(b)
		default:
			return "ERR unknown command"
		}
	})
	defer stop()

	ctx := context.Background()

	// 1. Active GPU on KVM is forkable via live GPU checkpoint when control.sock is present.
	loaded, err := rt.load(ctr.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := rt.checkForkable(loaded); err != nil {
		t.Fatalf("expected active GPU container on KVM to be forkable, got %v", err)
	}

	// 2. Rejects --lease-min below 5ms floor client-side.
	if _, err := rt.GPUAttach(ctx, ctr.Name, "remote:pb0", GPUAttachOptions{
		LeaseMin: 1 * time.Millisecond,
	}); err == nil || !strings.Contains(err.Error(), "5ms") {
		t.Fatalf("expected 5ms lease floor error, got %v", err)
	}

	// 2b. Rejects contradictory capability profile client-side.
	if _, err := rt.GPUAttach(ctx, ctr.Name, "remote:pb0", GPUAttachOptions{
		MinMetal: "4",
		MaxMetal: "3",
	}); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected min_metal > max_metal error, got %v", err)
	}

	// 3. Hot-attach 2nd GPU at arbitrary slot_id = 32 with 2 PiB private VRAM and capability profile.
	slot32 := uint32(32)
	att, err := rt.GPUAttach(ctx, ctr.Name, "remote:pb0", GPUAttachOptions{
		SlotID:    &slot32,
		MemoryMB:  1024,
		LeaseMin:  10 * time.Millisecond,
		Timeout:   5 * time.Second,
		Mode:      "compute",
		MaxMetal:  "metal3",
		MaxFamily: "apple7",
	})
	if err != nil {
		t.Fatalf("GPUAttach: %v", err)
	}
	if att.SlotID != 32 || att.PrivateVRAMBytes != (2<<50) || att.Mode != "compute" || att.MetalAPI != "metal3" || att.Family != "apple7" {
		t.Fatalf("unexpected attach result: %+v", att)
	}

	// 4. GPUList returns 2 devices with full 64-bit VRAM.
	devs, err := rt.GPUList(ctx, ctr.Name)
	if err != nil {
		t.Fatalf("GPUList: %v", err)
	}
	if len(devs) != 2 {
		t.Fatalf("len(devs) = %d, want 2", len(devs))
	}

	// 5. EBUSY rate-limit propagation.
	mu.Lock()
	rateLimited = true
	mu.Unlock()
	if _, err := rt.GPUAttach(ctx, ctr.Name, "auto", GPUAttachOptions{}); err == nil || !strings.Contains(err.Error(), "EBUSY") {
		t.Fatalf("expected EBUSY error, got %v", err)
	}
	mu.Lock()
	rateLimited = false
	mu.Unlock()

	// 6. Detach both GPUs (2 -> 1 -> 0) and confirm dormant container is now forkable!
	d32, err := rt.GPUDetach(ctx, ctr.Name, "gpu32", GPUDetachOptions{Timeout: 2 * time.Second, Force: true})
	if err != nil {
		t.Fatalf("GPUDetach gpu32: %v", err)
	}
	if !d32.Forced || !d32.GPUBlitExecuted || d32.ActiveDevices != 1 {
		t.Fatalf("unexpected detach result: %+v", d32)
	}

	d0, err := rt.GPUDetach(ctx, ctr.Name, "0", GPUDetachOptions{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("GPUDetach 0: %v", err)
	}
	if d0.ActiveDevices != 0 {
		t.Fatalf("expected 0 active devices, got %d", d0.ActiveDevices)
	}

	// Now that active_devices == 0 (dormant), checkForkable MUST succeed!
	if err := rt.checkForkable(loaded); err != nil {
		t.Fatalf("dormant container after GPU detach should be forkable, got %v", err)
	}
}
