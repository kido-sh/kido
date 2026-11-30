# Copyright (c) 2026 The kido authors
# SPDX-License-Identifier: Apache-2.0

defmodule KidoSandboxTest do
  use ExUnit.Case, async: false

  alias KidoSandbox.{CLI, DaemonClient, JSON, Pool}

  setup do
    tmp = make_short_tmp_dir("ksb")
    home = Path.join(tmp, "home")
    File.mkdir_p!(home)
    fake_bin = write_fake_kido!(tmp)

    on_exit(fn -> File.rm_rf!(tmp) end)

    {:ok, tmp: tmp, home: home, fake_bin: fake_bin}
  end

  describe "JSON zero-dependency codec" do
    test "fallback encoder and decoder round-trip nested kido-d payloads" do
      payload = %{
        "op" => "fork",
        "fork" => %{
          "source" => "warm-elixir",
          "autoRemove" => true,
          "diskMode" => "ephemeral",
          "isolation" => "strict",
          "note" => "line1\n\"quoted\"\\slash"
        },
        "nums" => [0, -42, 3.14, nil, false]
      }

      {:ok, encoded} = JSON.encode_fallback(payload)
      {:ok, decoded} = JSON.decode_fallback(encoded)
      assert decoded == payload
    end
  end

  describe "DaemonClient Unix socket RPC" do
    test "socket_path matches runtime.SlotDaemonSocketPath FNV-1a parity" do
      assert DaemonClient.socket_path("/tmp/kido") == "/tmp/kido/kido-d.sock"

      long_dir =
        "/tmp/very/long/kido/data/path/exceeding/one/hundred/bytes/for/fnv1a/parity/check/1234567890/abcdef"

      assert DaemonClient.fnv1a64(long_dir) == 0x39463F737A2C2511
      sock = DaemonClient.socket_path(long_dir)
      assert String.ends_with?(sock, "kido-d-39463f737a2c2511.sock")
    end

    test "speaks status, prewarm, and fork over {:local, sock_path}", %{tmp: tmp} do
      {sock_path, server_pid} = start_mock_daemon!(tmp)
      on_exit(fn -> stop_mock_daemon(server_pid) end)

      assert {:ok, st} = DaemonClient.status(socket_path: sock_path)
      assert st["poolSize"] == 4
      assert st["isolation"] == "strict"

      assert {:ok, pre} = DaemonClient.prewarm("warm-elixir", socket_path: sock_path)
      assert pre["cachedSnapshots"] == 2

      assert {:ok, fres} =
               DaemonClient.fork("warm-elixir",
                 socket_path: sock_path,
                 name: "tenant-1",
                 network: "none",
                 rm: true,
                 disk_mode: "ephemeral",
                 disk_ram_budget: "64M",
                 disk_quota: "256M",
                 isolation: "strict"
               )

      assert String.starts_with?(fres.id, "dfk")
      assert fres.name == "tenant-1"
      assert fres.disk_mode == "ephemeral"
      assert fres.isolation == "strict"
    end

    test "returns :daemon_unreachable when socket is absent", %{tmp: tmp} do
      missing = Path.join(tmp, "absent.sock")
      assert {:error, :daemon_unreachable} = DaemonClient.status(socket_path: missing)
    end
  end

  describe "KidoSandbox high-level isolation API" do
    test "eval_isolated runs Elixir and Python safely with daemon fast path", %{
      tmp: tmp,
      home: home,
      fake_bin: fake_bin
    } do
      {sock_path, server_pid} = start_mock_daemon!(tmp)
      on_exit(fn -> stop_mock_daemon(server_pid) end)

      hostile_code = ~S[IO.puts("ok $(touch /tmp/pwned) `id` ; rm -rf /")]

      assert {:ok, res} =
               KidoSandbox.eval_isolated(hostile_code,
                 lang: :elixir,
                 snapshot: "warm-elixir",
                 kido_bin: fake_bin,
                 kido_home: home,
                 socket_path: sock_path
               )

      assert res.transport == :daemon
      assert res.exit_code == 0
      assert String.starts_with?(res.sandbox_id, "dfk")
      assert res.output =~ "lang=elixir"
      assert res.output =~ "decoded=" <> hostile_code

      assert {:ok, py_res} =
               KidoSandbox.eval_isolated("print(2 + 2)",
                 lang: :python,
                 snapshot: "warm-python",
                 kido_bin: fake_bin,
                 kido_home: home,
                 socket_path: sock_path
               )

      assert py_res.exit_code == 0
      assert py_res.output =~ "lang=python"
      assert py_res.output =~ "decoded=print(2 + 2)"

      # Verify microVMs were destroyed after eval.
      calls = read_cli_log(home)
      assert Enum.any?(calls, &(&1 == "rm -f -- " <> res.sandbox_id))
      assert Enum.any?(calls, &(&1 == "rm -f -- " <> py_res.sandbox_id))
    end

    test "falls back to kido CLI when kido-d is unreachable and enforces timeout + truncation", %{
      tmp: tmp,
      home: home,
      fake_bin: fake_bin
    } do
      missing_sock = Path.join(tmp, "no-daemon.sock")

      assert {:ok, res} =
               KidoSandbox.eval_isolated("FLOOD_OUTPUT",
                 lang: :elixir,
                 snapshot: "warm-elixir",
                 kido_bin: fake_bin,
                 kido_home: home,
                 socket_path: missing_sock,
                 max_output_bytes: 64
               )

      assert res.transport == :cli
      assert res.truncated == true
      assert String.ends_with?(res.output, "\n[truncated]")

      assert {:error, :timeout} =
               KidoSandbox.eval_isolated("SLEEP_FOREVER",
                 lang: :elixir,
                 snapshot: "warm-elixir",
                 kido_bin: fake_bin,
                 kido_home: home,
                 socket_path: missing_sock,
                 timeout_ms: 150
               )
    end

    test "fork_eval_many fans out concurrently and Pool reaps zombie VMs on caller crash", %{
      tmp: tmp,
      home: home,
      fake_bin: fake_bin
    } do
      {sock_path, server_pid} = start_mock_daemon!(tmp)
      on_exit(fn -> stop_mock_daemon(server_pid) end)

      pool =
        start_supervised!(
          {Pool,
           snapshot: "warm-elixir",
           kido_bin: fake_bin,
           kido_home: home,
           socket_path: sock_path,
           max_concurrency: 4}
        )

      items = for i <- 1..12, do: "item-#{i}"

      results =
        KidoSandbox.fork_eval_many(items,
          pool: pool,
          max_concurrency: 6,
          timeout_ms: 3_000
        )

      assert length(results) == 12
      assert Enum.all?(results, fn {:ok, r} -> r.exit_code == 0 and r.transport == :daemon end)

      st = KidoSandbox.stats(pool)
      assert st.total_evals == 12
      assert st.daemon_forks == 12
      assert st.active_vms == 0

      # Simulate abrupt caller process crash mid-eval; Pool must reap orphaned VM.
      parent = self()

      victim =
        spawn(fn ->
          {:ok, lease, _cfg} = Pool.checkout(pool)
          :ok = Pool.register_vm(pool, lease, "dfk999999999")
          send(parent, :leased)
          Process.sleep(:infinity)
        end)

      assert_receive :leased, 2_000
      Process.exit(victim, :kill)

      # Wait briefly for :DOWN handler and async reaper task.
      wait_until(fn ->
        KidoSandbox.stats(pool).reaped_zombies == 1 and
          Enum.any?(read_cli_log(home), &(&1 == "rm -f -- dfk999999999"))
      end)
    end

    test "rollback forks fresh replacement before removing old sandbox", %{
      tmp: tmp,
      home: home,
      fake_bin: fake_bin
    } do
      {sock_path, server_pid} = start_mock_daemon!(tmp)
      on_exit(fn -> stop_mock_daemon(server_pid) end)

      assert {:ok, rb} =
               KidoSandbox.rollback("old000000001", "warm-elixir",
                 kido_bin: fake_bin,
                 kido_home: home,
                 socket_path: sock_path
               )

      assert rb.previous_id == "old000000001"
      assert rb.snapshot == "warm-elixir"
      assert rb.transport == :daemon
      assert String.starts_with?(rb.id, "dfk")
      assert Enum.any?(read_cli_log(home), &(&1 == "rm -f -- old000000001"))
    end

    test "CLI rejects path traversal and invalid refs", %{fake_bin: fake_bin} do
      assert {:error, {:invalid_ref, "../escape"}} = CLI.destroy("../escape", kido_bin: fake_bin)
      assert {:error, {:invalid_ref, "bad;rm"}} = CLI.fork("bad;rm", kido_bin: fake_bin)
    end
  end

  @tag :live
  test "live integration against local kido installation" do
    if System.get_env("KIDO_LIVE_TEST") == "1" do
      snap = System.get_env("KIDO_LIVE_SNAPSHOT", "warm-elixir")

      assert {:ok, res} =
               KidoSandbox.eval_isolated(~S[IO.puts(21 * 2)],
                 lang: :elixir,
                 snapshot: snap,
                 timeout_ms: 10_000
               )

      assert res.exit_code == 0
      assert String.trim(res.output) == "42"
    end
  end

  defp make_short_tmp_dir(prefix) do
    rand = :crypto.strong_rand_bytes(4) |> Base.encode16(case: :lower)
    dir = Path.join("/tmp", "#{prefix}-#{rand}")
    File.mkdir_p!(dir)
    dir
  end

  defp write_fake_kido!(dir) do
    path = Path.join(dir, "kido")

    script = ~S"""
    #!/bin/sh
    set -eu
    mkdir -p "$KIDO_HOME"
    printf '%s\n' "$*" >> "$KIDO_HOME/cli.log"
    cmd="$1"
    shift
    case "$cmd" in
      fork)
        seq_file="$KIDO_HOME/seq"
        n=1
        if [ -f "$seq_file" ]; then
          n=$(($(cat "$seq_file") + 1))
        fi
        printf '%s' "$n" > "$seq_file"
        printf 'cfk%09d\n' "$n"
        exit 0
        ;;
      rm)
        exit 0
        ;;
      snapshot)
        exit 0
        ;;
      exec)
        while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do
          shift
        done
        [ "$#" -gt 0 ] && shift
        sb_id="$1"
        shift
        prog="$1"
        shift
        if [ "$prog" = "elixir" ]; then
          # args: -e <runner> -- <b64>
          b64="$4"
          lang="elixir"
        else
          # args: -c <runner> <b64>
          b64="$3"
          lang="python"
        fi
        decoded=$(printf '%s' "$b64" | base64 -d 2>/dev/null || printf '%s' "$b64" | base64 -D)
        if [ "$decoded" = "SLEEP_FOREVER" ]; then
          sleep 10
          exit 0
        fi
        if [ "$decoded" = "FLOOD_OUTPUT" ]; then
          awk 'BEGIN { for (i = 0; i < 200; i++) printf "AAAAAAAAAA" }'
          exit 0
        fi
        printf 'sb=%s lang=%s decoded=%s\n' "$sb_id" "$lang" "$decoded"
        exit 0
        ;;
      *)
        printf 'unknown cmd: %s\n' "$cmd" >&2
        exit 125
        ;;
    esac
    """

    File.write!(path, script)
    File.chmod!(path, 0o700)
    path
  end

  defp read_cli_log(home) do
    log = Path.join(home, "cli.log")

    if File.exists?(log) do
      log |> File.read!() |> String.split("\n", trim: true)
    else
      []
    end
  end

  defp start_mock_daemon!(dir) do
    sock_path = Path.join(dir, "kido-d.sock")
    parent = self()
    counter = :atomics.new(1, signed: false)

    pid =
      spawn(fn ->
        {:ok, lsock} =
          :gen_tcp.listen(0, [
            :binary,
            {:ifaddr, {:local, String.to_charlist(sock_path)}},
            packet: :raw,
            active: false,
            reuseaddr: true
          ])

        send(parent, {:daemon_ready, self()})
        accept_loop(lsock, sock_path, counter)
      end)

    assert_receive {:daemon_ready, ^pid}, 2_000
    {sock_path, pid}
  end

  defp stop_mock_daemon(pid) do
    if Process.alive?(pid), do: Process.exit(pid, :kill)
  end

  defp accept_loop(lsock, sock_path, counter) do
    case :gen_tcp.accept(lsock) do
      {:ok, sock} ->
        spawn(fn -> handle_client(sock, sock_path, counter, <<>>) end)
        accept_loop(lsock, sock_path, counter)

      {:error, _} ->
        :ok
    end
  end

  defp handle_client(sock, sock_path, counter, buf) do
    case :gen_tcp.recv(sock, 0, 5_000) do
      {:ok, data} ->
        next = buf <> data

        case :binary.split(next, "\n") do
          [line, rest] ->
            {:ok, req} = JSON.decode(line)
            resp = mock_dispatch(req, sock_path, counter)
            {:ok, encoded} = JSON.encode(resp)
            :ok = :gen_tcp.send(sock, [encoded, "\n"])
            handle_client(sock, sock_path, counter, rest)

          [_incomplete] ->
            handle_client(sock, sock_path, counter, next)
        end

      {:error, _} ->
        :gen_tcp.close(sock)
    end
  end

  defp mock_dispatch(%{"op" => "status"}, sock_path, counter) do
    %{
      "ok" => true,
      "status" => %{
        "pid" => 4242,
        "socket" => sock_path,
        "poolSize" => 4,
        "maxRamMiB" => 4096,
        "isolation" => "strict",
        "warmSlots" => %{"2" => 4},
        "cachedSnapshots" => 1,
        "forksServed" => :atomics.get(counter, 1)
      }
    }
  end

  defp mock_dispatch(%{"op" => "prewarm"}, sock_path, counter) do
    %{
      "ok" => true,
      "status" => %{
        "pid" => 4242,
        "socket" => sock_path,
        "poolSize" => 4,
        "maxRamMiB" => 4096,
        "isolation" => "strict",
        "warmSlots" => %{"2" => 4},
        "cachedSnapshots" => 2,
        "forksServed" => :atomics.get(counter, 1)
      }
    }
  end

  defp mock_dispatch(%{"op" => "fork", "fork" => f}, _sock_path, counter) do
    n = :atomics.add_get(counter, 1, 1)
    id = "dfk" <> String.pad_leading(Integer.to_string(n), 9, "0")

    %{
      "ok" => true,
      "pid" => 10_000 + n,
      "fork" => %{
        "id" => id,
        "name" => Map.get(f, "name", "fork-#{n}"),
        "state" => "running",
        "backend" => "kvm",
        "pid" => 10_000 + n,
        "diskMode" => Map.get(f, "diskMode", "ephemeral"),
        "isolation" => Map.get(f, "isolation", "strict"),
        "forkDurationNs" => 4_500_000
      }
    }
  end

  defp wait_until(fun, attempts \\ 40)
  defp wait_until(fun, 0), do: assert(fun.())

  defp wait_until(fun, attempts) do
    if fun.() do
      :ok
    else
      Process.sleep(50)
      wait_until(fun, attempts - 1)
    end
  end
end
