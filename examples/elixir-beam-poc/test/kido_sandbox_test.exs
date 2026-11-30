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

  describe "JSON zero-dependency RFC 8259 codec" do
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

    test "rejects malformed unicode escapes, lone surrogates, trailing commas, leading zeros, and deep nesting" do
      assert {:error, :invalid_unicode_escape} = JSON.decode_fallback(~S("\u-001"))
      assert {:error, :invalid_unicode_escape} = JSON.decode_fallback(~S("\u+041"))
      assert {:error, :invalid_surrogate} = JSON.decode_fallback(~S("\uDC00"))
      assert {:error, :invalid_surrogate} = JSON.decode_fallback(~S("\uD83D"))
      assert {:error, :trailing_comma} = JSON.decode_fallback(~S({"a":1,}))
      assert {:error, :trailing_comma} = JSON.decode_fallback("[1,]")
      assert {:error, :invalid_number} = JSON.decode_fallback("01")
      assert {:error, :invalid_number} = JSON.decode_fallback("-01")
      assert {:error, :invalid_number} = JSON.decode_fallback("01.5")

      deep = String.duplicate("[", 140) <> String.duplicate("]", 140)
      assert {:error, :max_depth_exceeded} = JSON.decode_fallback(deep)
    end
  end

  describe "DaemonClient Unix socket RPC" do
    test "socket_path matches runtime.SlotDaemonSocketPath clean + FNV-1a + TMPDIR parity" do
      assert DaemonClient.clean_posix_path("relative/./dir/../x") == "relative/x"
      assert DaemonClient.clean_posix_path("~user//kido/") == "~user/kido"
      assert DaemonClient.socket_path("/tmp//kido/./sub/..") == "/tmp/kido/kido-d.sock"

      long_unclean =
        "/tmp//very/long/kido/data/path/./exceeding/one/hundred/bytes/for/fnv1a/parity/check/1234567890/abcdef/"

      old_tmp = System.get_env("TMPDIR")
      System.put_env("TMPDIR", "/tmp")

      try do
        assert DaemonClient.socket_path(long_unclean) == "/tmp/kido-d-39463f737a2c2511.sock"
      after
        if old_tmp, do: System.put_env("TMPDIR", old_tmp), else: System.delete_env("TMPDIR")
      end
    end

    test "speaks status, prewarm, and fork over {:local, sock_path} and validates inputs", %{tmp: tmp} do
      {sock_path, server_pid, _agent} = start_mock_daemon!(tmp)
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

      # DaemonClient.fork validates trailing newlines and byte sizes too.
      assert {:error, {:invalid_ref, _}} = DaemonClient.fork("warm\n", socket_path: sock_path)

      assert {:error, {:invalid_byte_size, :disk_quota, _}} =
               DaemonClient.fork("warm-elixir", socket_path: sock_path, disk_quota: "256M\n")
    end

    test "returns :daemon_unreachable when socket is absent", %{tmp: tmp} do
      missing = Path.join(tmp, "absent.sock")
      assert {:error, :daemon_unreachable} = DaemonClient.status(socket_path: missing)
    end
  end

  describe "KidoSandbox high-level isolation and Pool hardening" do
    test "eval_isolated runs Elixir and Python safely with daemon fast path", %{
      tmp: tmp,
      home: home,
      fake_bin: fake_bin
    } do
      {sock_path, server_pid, _agent} = start_mock_daemon!(tmp)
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
    end

    test "continuous stdout flood cannot starve timeout_ms and OS child is terminated", %{
      tmp: tmp,
      home: home,
      fake_bin: fake_bin
    } do
      missing_sock = Path.join(tmp, "no-daemon.sock")

      t0 = System.monotonic_time(:millisecond)

      assert {:error, :timeout} =
               KidoSandbox.eval_isolated("FLOOD_FOREVER",
                 lang: :elixir,
                 snapshot: "warm-elixir",
                 kido_bin: fake_bin,
                 kido_home: home,
                 socket_path: missing_sock,
                 max_output_bytes: 64,
                 timeout_ms: 150
               )

      elapsed = System.monotonic_time(:millisecond) - t0
      assert elapsed < 2_000

      # Confirm the timed-out OS process was killed (not orphaned).
      pid_path = Path.join(home, "flood.pid")

      if File.exists?(pid_path) do
        pid_str = pid_path |> File.read!() |> String.trim()
        assert {_, status} = System.cmd("kill", ["-0", pid_str], stderr_to_stdout: true)
        assert status != 0
      end
    end

    test "Pool checkout timeout cancel, security lock, auth check, and concurrent shutdown reap",
         %{tmp: tmp, home: home, fake_bin: fake_bin} do
      # Pool rejects invalid config upfront.
      assert {:error, {:invalid_config, _}} = GenServer.start(Pool, snapshot: "../bad")
      assert {:error, {:invalid_config, _}} = GenServer.start(Pool, snapshot: "ok", disk_quota: "badsize")

      {sock_path, server_pid, req_agent} = start_mock_daemon!(tmp)
      on_exit(fn -> stop_mock_daemon(server_pid) end)

      {:ok, pool} =
        GenServer.start(
          Pool,
          snapshot: "warm-elixir",
          kido_bin: fake_bin,
          kido_home: home,
          socket_path: sock_path,
          max_concurrency: 1,
          network: "none",
          isolation: "strict",
          disk_quota: "128M",
          prewarm: false
        )

      # Per-call opts cannot loosen Pool security policy.
      assert {:ok, _} =
               KidoSandbox.eval_isolated("hello",
                 pool: pool,
                 network: "default",
                 isolation: "standard",
                 disk_quota: "99G",
                 kido_bin: "/nonexistent/evil"
               )

      # Untrusted item map in fork_eval_many cannot clear outer :pool via opts: [pool: nil].
      assert [{:ok, _}] =
               KidoSandbox.fork_eval_many(
                 [
                   %{
                     code: "sneaky",
                     opts: [
                       pool: nil,
                       snapshot: "other-snap",
                       network: "default",
                       isolation: "standard",
                       kido_bin: "/nonexistent/evil"
                     ]
                   }
                 ],
                 pool: pool
               )

      fork_reqs = Agent.get(req_agent, fn reqs -> Enum.filter(reqs, &(&1["op"] == "fork")) end)
      assert [%{"fork" => f1}, %{"fork" => f2}] = fork_reqs

      for f <- [f1, f2] do
        assert f["source"] == "warm-elixir"
        assert f["network"] == "none"
        assert f["isolation"] == "strict"
        assert f["diskQuota"] == "128M"
      end

      # Checkout timeout cancels queued waiter without leaking slot.
      {:ok, lease1, _cfg} = Pool.checkout(pool)
      assert {:error, :checkout_timeout} = Pool.checkout(pool, 60)
      Process.sleep(30)
      assert KidoSandbox.stats(pool).waiting_callers == 0

      # Foreign PID cannot hijack register_vm for lease1.
      foreign_res =
        Task.async(fn -> Pool.register_vm(pool, lease1, "dfk000000099") end) |> Task.await()

      assert {:error, :unauthorized_lease} = foreign_res
      assert :ok = Pool.register_vm(pool, lease1, "dfk000000077")

      # Supervisor shutdown reaps active VMs cleanly in terminate/2.
      GenServer.stop(pool, :shutdown)
      assert Enum.any?(read_cli_log(home), &(&1 == "rm -f -- dfk000000077"))
    end

    test "fork_eval_many fans out concurrently and Pool reaps zombie VMs on caller crash", %{
      tmp: tmp,
      home: home,
      fake_bin: fake_bin
    } do
      {sock_path, server_pid, _agent} = start_mock_daemon!(tmp)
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
      {sock_path, server_pid, _agent} = start_mock_daemon!(tmp)
      on_exit(fn -> stop_mock_daemon(server_pid) end)

      assert {:ok, rb} =
               KidoSandbox.rollback("old000000001", "warm-elixir",
                 kido_bin: fake_bin,
                 kido_home: home,
                 socket_path: sock_path
               )

      assert rb.previous_id == "old000000001"
      assert rb.snapshot == "warm-elixir"
      assert Enum.any?(read_cli_log(home), &(&1 == "rm -f -- old000000001"))
    end

    test "CLI rejects trailing newlines, bad workdir, bad user, and bad byte sizes", %{
      fake_bin: fake_bin
    } do
      assert {:error, {:invalid_ref, _}} = CLI.destroy("ok\n", kido_bin: fake_bin)
      assert {:error, {:invalid_ref, _}} = CLI.fork("bad;rm", kido_bin: fake_bin)
      assert {:error, {:invalid_workdir, _}} = CLI.exec("sb1", ["id"], workdir: "relative", kido_bin: fake_bin)
      assert {:error, {:invalid_user, _}} = CLI.exec("sb1", ["id"], user: "-root", kido_bin: fake_bin)
      assert {:error, {:invalid_user, _}} = CLI.exec("sb1", ["id"], user: "root\n", kido_bin: fake_bin)
      assert {:error, {:invalid_byte_size, :disk_quota, _}} = CLI.fork("snap", disk_quota: "-5M", kido_bin: fake_bin)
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
          b64="$4"
          lang="elixir"
        else
          b64="$3"
          lang="python"
        fi
        decoded=$(printf '%s' "$b64" | base64 -d 2>/dev/null || printf '%s' "$b64" | base64 -D)
        if [ "$decoded" = "FLOOD_FOREVER" ]; then
          printf '%s' "$$" > "$KIDO_HOME/flood.pid"
          while true; do
            printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n'
          done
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
    {:ok, req_agent} = Agent.start_link(fn -> [] end)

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
        accept_loop(lsock, sock_path, counter, req_agent)
      end)

    assert_receive {:daemon_ready, ^pid}, 2_000
    {sock_path, pid, req_agent}
  end

  defp stop_mock_daemon(pid) do
    if Process.alive?(pid), do: Process.exit(pid, :kill)
  end

  defp accept_loop(lsock, sock_path, counter, req_agent) do
    case :gen_tcp.accept(lsock) do
      {:ok, sock} ->
        spawn(fn -> handle_client(sock, sock_path, counter, req_agent, <<>>) end)
        accept_loop(lsock, sock_path, counter, req_agent)

      {:error, _} ->
        :ok
    end
  end

  defp handle_client(sock, sock_path, counter, req_agent, buf) do
    case :gen_tcp.recv(sock, 0, 5_000) do
      {:ok, data} ->
        next = buf <> data

        case :binary.split(next, "\n") do
          [line, rest] ->
            {:ok, req} = JSON.decode(line)
            Agent.update(req_agent, fn list -> list ++ [req] end)
            resp = mock_dispatch(req, sock_path, counter)
            {:ok, encoded} = JSON.encode(resp)
            :ok = :gen_tcp.send(sock, [encoded, "\n"])
            handle_client(sock, sock_path, counter, req_agent, rest)

          [_incomplete] ->
            handle_client(sock, sock_path, counter, req_agent, next)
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
