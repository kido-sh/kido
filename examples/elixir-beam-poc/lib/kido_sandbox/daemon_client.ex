# Copyright (c) 2026 The kido authors
# SPDX-License-Identifier: Apache-2.0

defmodule KidoSandbox.DaemonClient do
  @moduledoc """
  Direct Erlang `:gen_tcp` Unix domain socket (`{:local, sock_path}`) client
  for `kido-d` JSON-line RPC (`status`, `prewarm`, `fork`).

  Bypasses CLI subprocess spawning for sub-10ms BEAM-to-KVM microVM forking.
  """

  import Bitwise

  alias KidoSandbox.{CLI, JSON}

  @max_rpc_bytes 65_536
  @max_sock_path 100
  @def_connect_ms 500
  @def_status_ms 10_000
  @def_prewarm_ms 15_000
  @def_fork_ms 45_000
  @fnv64_offset 0xCBF29CE484222325
  @fnv64_prime 0x100000001B3
  @fnv64_mask 0xFFFFFFFFFFFFFFFF

  @doc """
  Returns `$KIDO_HOME` or `~/.kido`, matching `runtime.DefaultHome`.
  """
  @spec default_home() :: String.t()
  def default_home do
    case System.get_env("KIDO_HOME") do
      nil -> Path.join(System.user_home!(), ".kido")
      "" -> Path.join(System.user_home!(), ".kido")
      dir -> dir
    end
  end

  @doc """
  Cleans a POSIX path matching Go `filepath.Clean` (no cwd or `~` expansion).
  """
  @spec clean_posix_path(String.t()) :: String.t()
  def clean_posix_path(""), do: "."

  def clean_posix_path(path) when is_binary(path) do
    abs? = String.starts_with?(path, "/")
    parts = String.split(path, "/", trim: true)
    cleaned = reduce_path_parts(parts, [], abs?)

    case {abs?, cleaned} do
      {true, []} -> "/"
      {true, list} -> "/" <> Enum.join(list, "/")
      {false, []} -> "."
      {false, list} -> Enum.join(list, "/")
    end
  end

  defp reduce_path_parts([], acc, _abs?), do: Enum.reverse(acc)
  defp reduce_path_parts(["." | rest], acc, abs?), do: reduce_path_parts(rest, acc, abs?)

  defp reduce_path_parts([".." | rest], acc, abs?) do
    case acc do
      [] when abs? -> reduce_path_parts(rest, [], true)
      [] -> reduce_path_parts(rest, [".."], false)
      [".." | _] -> reduce_path_parts(rest, [".." | acc], abs?)
      [_ | tail] -> reduce_path_parts(rest, tail, abs?)
    end
  end

  defp reduce_path_parts([seg | rest], acc, abs?) do
    reduce_path_parts(rest, [seg | acc], abs?)
  end

  defp go_temp_dir do
    case System.get_env("TMPDIR") do
      nil -> "/tmp"
      "" -> "/tmp"
      dir -> dir
    end
  end

  @doc """
  Computes the `kido-d` Unix socket path matching `runtime.SlotDaemonSocketPath`
  byte-for-byte, falling back to an FNV-1a 64-bit hashed path under `$TMPDIR`
  (or `/tmp`) when >= 100 bytes.
  """
  @spec socket_path(String.t() | nil) :: String.t()
  def socket_path(home \\ nil) do
    base = home || default_home()
    cleaned_base = clean_posix_path(base)
    candidate = clean_posix_path(cleaned_base <> "/kido-d.sock")

    if byte_size(candidate) < @max_sock_path do
      candidate
    else
      hash_hex = cleaned_base |> fnv1a64() |> Integer.to_string(16) |> String.downcase()
      clean_posix_path(go_temp_dir() <> "/kido-d-" <> hash_hex <> ".sock")
    end
  end

  @doc false
  @spec fnv1a64(binary()) :: non_neg_integer()
  def fnv1a64(bin) when is_binary(bin) do
    do_fnv1a64(bin, @fnv64_offset)
  end

  defp do_fnv1a64(<<>>, h), do: h

  defp do_fnv1a64(<<b, rest::binary>>, h) do
    next = bxor(h, b) * @fnv64_prime &&& @fnv64_mask
    do_fnv1a64(rest, next)
  end

  @doc """
  Queries live `kido-d` slot pool and snapshot cache status.
  """
  @spec status(keyword()) :: {:ok, map()} | {:error, term()}
  def status(opts \\ []) do
    sock_path = resolve_socket_path(opts)
    timeout = Keyword.get(opts, :timeout_ms, @def_status_ms)

    with {:ok, %{"status" => st}} when is_map(st) <-
           rpc(sock_path, %{"op" => "status"}, timeout, opts) do
      {:ok, st}
    else
      {:ok, _} -> {:error, :missing_status_payload}
      {:error, _} = err -> err
    end
  end

  @doc """
  Pre-warms a named snapshot (or `snap_dir` / `cpus`) into `kido-d`.
  """
  @spec prewarm(String.t(), keyword()) :: {:ok, map() | nil} | {:error, term()}
  def prewarm(snapshot_name, opts \\ []) when is_binary(snapshot_name) do
    with :ok <- CLI.validate_ref(snapshot_name) do
      sock_path = resolve_socket_path(opts)
      timeout = Keyword.get(opts, :timeout_ms, @def_prewarm_ms)

      req =
        %{"op" => "prewarm", "source" => snapshot_name}
        |> maybe_put("snapDir", Keyword.get(opts, :snap_dir))
        |> maybe_put_pos("cpus", Keyword.get(opts, :cpus))

      case rpc(sock_path, req, timeout, opts) do
        {:ok, resp} -> {:ok, Map.get(resp, "status")}
        {:error, _} = err -> err
      end
    end
  end

  @doc """
  Issues a direct `FORK` RPC over `kido-d` Unix domain socket.

  Field names match `internal/runtime/slotpool.go` (`SlotClaimRPC` / `ForkRPCRequest`).
  """
  @spec fork(String.t(), keyword()) :: {:ok, map()} | {:error, term()}
  def fork(source, opts \\ []) when is_binary(source) do
    with :ok <- CLI.validate_ref(source),
         :ok <- CLI.validate_opt_ref(Keyword.get(opts, :name)),
         :ok <- CLI.validate_network(Keyword.get(opts, :network)),
         :ok <- CLI.validate_disk_mode(Keyword.get(opts, :disk_mode)),
         :ok <- CLI.validate_byte_size(:disk_ram_budget, Keyword.get(opts, :disk_ram_budget)),
         :ok <- CLI.validate_byte_size(:disk_quota, Keyword.get(opts, :disk_quota)),
         :ok <- CLI.validate_isolation(Keyword.get(opts, :isolation)) do
      sock_path = resolve_socket_path(opts)
      timeout = Keyword.get(opts, :timeout_ms, @def_fork_ms)

      fork_req =
        %{"source" => source}
        |> maybe_put("name", Keyword.get(opts, :name))
        |> maybe_put("network", Keyword.get(opts, :network))
        |> maybe_put_true("autoRemove", Keyword.get(opts, :rm, true))
        |> maybe_put("diskMode", Keyword.get(opts, :disk_mode))
        |> maybe_put("diskRamBudget", Keyword.get(opts, :disk_ram_budget))
        |> maybe_put("diskQuota", Keyword.get(opts, :disk_quota))
        |> maybe_put_true("hugepages", Keyword.get(opts, :hugepages, false))
        |> maybe_put("isolation", Keyword.get(opts, :isolation))
        |> maybe_put_true("headless", Keyword.get(opts, :headless, false))

      req = %{"op" => "fork", "fork" => fork_req}

      case rpc(sock_path, req, timeout, opts) do
        {:ok, %{"fork" => %{"id" => id} = fork_res}} when is_binary(id) ->
          case CLI.validate_ref(id) do
            :ok ->
              {:ok,
               %{
                 id: id,
                 name: Map.get(fork_res, "name", id),
                 state: Map.get(fork_res, "state", "running"),
                 backend: Map.get(fork_res, "backend", ""),
                 pid: Map.get(fork_res, "pid", 0),
                 disk_mode: Map.get(fork_res, "diskMode", ""),
                 isolation: Map.get(fork_res, "isolation", ""),
                 fork_duration_ns: Map.get(fork_res, "forkDurationNs", 0)
               }}

            {:error, _} ->
              {:error, :invalid_fork_id}
          end

        {:ok, _} ->
          {:error, :missing_fork_payload}

        {:error, _} = err ->
          err
      end
    end
  end

  defp resolve_socket_path(opts) do
    Keyword.get(opts, :socket_path) || socket_path(Keyword.get(opts, :kido_home))
  end

  defp rpc(sock_path, req_map, timeout_ms, opts) do
    connect_ms = Keyword.get(opts, :connect_timeout_ms, @def_connect_ms)

    with {:ok, json_bin} <- JSON.encode(req_map),
         {:ok, sock} <- connect_unix(sock_path, connect_ms) do
      try do
        deadline = System.monotonic_time(:millisecond) + timeout_ms

        with :ok <- :gen_tcp.send(sock, [json_bin, "\n"]),
             {:ok, line} <- recv_line(sock, <<>>, deadline),
             {:ok, resp} <- JSON.decode(line) do
          parse_rpc_response(resp)
        else
          {:error, :closed} -> {:error, :daemon_closed}
          {:error, reason} -> {:error, reason}
        end
      after
        :gen_tcp.close(sock)
      end
    end
  end

  defp connect_unix(sock_path, timeout_ms) do
    addr = {:local, String.to_charlist(sock_path)}
    tcp_opts = [:binary, packet: :raw, active: false, recbuf: @max_rpc_bytes]

    case :gen_tcp.connect(addr, 0, tcp_opts, timeout_ms) do
      {:ok, sock} ->
        {:ok, sock}

      {:error, reason} when reason in [:enoent, :econnrefused, :eaccess, :timeout] ->
        {:error, :daemon_unreachable}

      {:error, reason} ->
        {:error, {:daemon_connect_failed, reason}}
    end
  end

  defp recv_line(sock, acc, deadline) do
    remaining = deadline - System.monotonic_time(:millisecond)

    if remaining <= 0 do
      {:error, :timeout}
    else
      case :gen_tcp.recv(sock, 0, remaining) do
        {:ok, chunk} ->
          next = acc <> chunk

          if byte_size(next) > @max_rpc_bytes do
            {:error, :response_too_large}
          else
            case :binary.split(next, "\n") do
              [line, _rest] -> {:ok, line}
              [_incomplete] -> recv_line(sock, next, deadline)
            end
          end

        {:error, :closed} when byte_size(acc) > 0 ->
          {:ok, String.trim_trailing(acc, "\r\n")}

        {:error, reason} ->
          {:error, reason}
      end
    end
  end

  defp parse_rpc_response(%{"ok" => true} = resp), do: {:ok, resp}

  defp parse_rpc_response(%{"ok" => false, "error" => msg}) when is_binary(msg) and msg != "" do
    {:error, {:daemon_error, msg}}
  end

  defp parse_rpc_response(%{"ok" => false}), do: {:error, {:daemon_error, "kido-d request failed"}}
  defp parse_rpc_response(_), do: {:error, :invalid_daemon_response}

  defp maybe_put(map, _key, nil), do: map
  defp maybe_put(map, _key, ""), do: map
  defp maybe_put(map, key, val), do: Map.put(map, key, val)

  defp maybe_put_true(map, key, true), do: Map.put(map, key, true)
  defp maybe_put_true(map, _key, _), do: map

  defp maybe_put_pos(map, key, n) when is_integer(n) and n > 0, do: Map.put(map, key, n)
  defp maybe_put_pos(map, _key, _), do: map
end
