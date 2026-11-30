# Copyright (c) 2026 The kido authors
# SPDX-License-Identifier: Apache-2.0

defmodule KidoSandbox.CLI do
  @moduledoc """
  Safe Erlang Port wrapper around the `kido` executable.

  Always uses `Port.open({:spawn_executable, bin}, args: ...)` (direct `execve`
  argv arrays, never a shell) with strict input validation, wall-clock timeouts,
  and bounded output capture to protect the host BEAM node from untrusted guests.
  """

  alias KidoSandbox.DaemonClient

  @ref_re ~r/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/
  @env_key_re ~r/^[A-Za-z_][A-Za-z0-9_]*$/
  @valid_disk_modes ["auto", "ephemeral", "persistent"]
  @valid_isolations ["standard", "strict"]
  @def_timeout_ms 30_000
  @def_max_out 1_048_576
  @trunc_marker "\n[truncated]"

  @doc """
  Validates a container ID, sandbox name, or snapshot name.
  Rejects path traversal, leading hyphens, control chars, and shell metacharacters.
  """
  @spec validate_ref(term()) :: :ok | {:error, {:invalid_ref, term()}}
  def validate_ref(val) when is_binary(val) do
    if not String.contains?(val, "..") and Regex.match?(@ref_re, val) do
      :ok
    else
      {:error, {:invalid_ref, val}}
    end
  end

  def validate_ref(val), do: {:error, {:invalid_ref, val}}

  @doc """
  Executes `kido fork` via direct argv (fallback when `kido-d` is unreachable).
  """
  @spec fork(String.t(), keyword()) :: {:ok, String.t()} | {:error, term()}
  def fork(source, opts \\ []) do
    with :ok <- validate_ref(source),
         :ok <- validate_opt_ref(Keyword.get(opts, :name)),
         :ok <- validate_disk_mode(Keyword.get(opts, :disk_mode)),
         :ok <- validate_isolation(Keyword.get(opts, :isolation)),
         :ok <- validate_network(Keyword.get(opts, :network)) do
      args =
        ["fork"]
        |> add_opt("--name", Keyword.get(opts, :name))
        |> add_opt("--network", Keyword.get(opts, :network))
        |> add_flag("--rm", Keyword.get(opts, :rm, true))
        |> add_opt("--disk-mode", Keyword.get(opts, :disk_mode))
        |> add_opt("--disk-ram-budget", Keyword.get(opts, :disk_ram_budget))
        |> add_opt("--disk-quota", Keyword.get(opts, :disk_quota))
        |> add_opt("--isolation", Keyword.get(opts, :isolation))
        |> add_flag("--headless", Keyword.get(opts, :headless, false))
        |> Kernel.++(["--", source])

      case run(args, opts) do
        {:ok, %{exit_code: 0, output: out}} ->
          id = out |> String.trim() |> String.split("\n") |> List.last() |> to_string() |> String.trim()
          if id != "", do: {:ok, id}, else: {:error, :empty_fork_id}

        {:ok, %{exit_code: code, output: out}} ->
          {:error, {:cli_error, code, String.trim(out)}}

        {:error, _} = err ->
          err
      end
    end
  end

  @doc """
  Executes an argv command directly inside a running sandbox with wall timeout
  and bounded output capture.
  """
  @spec exec(String.t(), [String.t()], keyword()) ::
          {:ok, %{exit_code: integer(), output: binary(), truncated: boolean()}}
          | {:error, term()}
  def exec(sandbox_id, cmd_argv, opts \\ []) when is_list(cmd_argv) do
    with :ok <- validate_ref(sandbox_id),
         :ok <- validate_argv(cmd_argv),
         {:ok, env_pairs} <- normalize_env(Keyword.get(opts, :env, [])) do
      env_flags = Enum.flat_map(env_pairs, fn pair -> ["-e", pair] end)

      args =
        ["exec"]
        |> Kernel.++(env_flags)
        |> add_opt("-w", Keyword.get(opts, :workdir))
        |> add_opt("-u", Keyword.get(opts, :user))
        |> Kernel.++(["--", sandbox_id | cmd_argv])

      run(args, opts)
    end
  end

  @doc """
  Creates a named live snapshot of a running sandbox.
  """
  @spec create_snapshot(String.t(), String.t(), keyword()) :: :ok | {:error, term()}
  def create_snapshot(sandbox_id, snap_name, opts \\ []) do
    with :ok <- validate_ref(sandbox_id),
         :ok <- validate_ref(snap_name) do
      args =
        ["snapshot", "create"]
        |> add_flag("--stop", Keyword.get(opts, :stop, false))
        |> Kernel.++(["--", sandbox_id, snap_name])

      case run(args, opts) do
        {:ok, %{exit_code: 0}} -> :ok
        {:ok, %{exit_code: code, output: out}} -> {:error, {:cli_error, code, String.trim(out)}}
        {:error, _} = err -> err
      end
    end
  end

  @doc """
  Stops and removes a sandbox via `kido rm [-f] -- ID`.
  """
  @spec destroy(String.t(), keyword()) :: :ok | {:error, term()}
  def destroy(sandbox_id, opts \\ []) do
    with :ok <- validate_ref(sandbox_id) do
      args =
        ["rm"]
        |> add_flag("-f", Keyword.get(opts, :force, true))
        |> Kernel.++(["--", sandbox_id])

      case run(args, opts) do
        {:ok, %{exit_code: 0}} -> :ok
        {:ok, %{exit_code: code, output: out}} -> {:error, {:cli_error, code, String.trim(out)}}
        {:error, _} = err -> err
      end
    end
  end

  @doc """
  Low-level safe executable invocation using `Port.open({:spawn_executable, bin}, ...)`.
  """
  @spec run([String.t()], keyword()) ::
          {:ok, %{exit_code: integer(), output: binary(), truncated: boolean()}}
          | {:error, term()}
  def run(args, opts \\ []) when is_list(args) do
    with {:ok, bin} <- resolve_kido_bin(opts) do
      home = Keyword.get(opts, :kido_home) || DaemonClient.default_home()
      timeout_ms = Keyword.get(opts, :timeout_ms, @def_timeout_ms)
      max_out = Keyword.get(opts, :max_output_bytes, @def_max_out)

      port_opts = [
        :binary,
        :exit_status,
        :stderr_to_stdout,
        {:args, args},
        {:env, [{~c"KIDO_HOME", String.to_charlist(home)}]}
      ]

      port = Port.open({:spawn_executable, bin}, port_opts)
      deadline = System.monotonic_time(:millisecond) + timeout_ms
      collect_port(port, [], 0, false, max_out, deadline)
    end
  end

  defp collect_port(port, chunks, size, truncated, max_out, deadline) do
    remaining = max(0, deadline - System.monotonic_time(:millisecond))

    receive do
      {^port, {:data, data}} ->
        {next_chunks, next_size, next_trunc} = append_bounded(chunks, size, truncated, data, max_out)
        collect_port(port, next_chunks, next_size, next_trunc, max_out, deadline)

      {^port, {:exit_status, status}} ->
        raw = chunks |> Enum.reverse() |> IO.iodata_to_binary()
        out = if truncated, do: raw <> @trunc_marker, else: raw
        {:ok, %{exit_code: status, output: out, truncated: truncated}}
    after
      remaining ->
        safe_close_port(port)
        drain_port(port)
        {:error, :timeout}
    end
  end

  defp append_bounded(chunks, size, true, _data, _max_out), do: {chunks, size, true}

  defp append_bounded(chunks, size, false, data, max_out) do
    rem_cap = max_out - size
    len = byte_size(data)

    cond do
      len <= rem_cap ->
        {[data | chunks], size + len, false}

      rem_cap > 0 ->
        {[binary_part(data, 0, rem_cap) | chunks], max_out, true}

      true ->
        {chunks, size, true}
    end
  end

  defp safe_close_port(port) do
    if Port.info(port) != nil do
      Port.close(port)
    end
  rescue
    ArgumentError -> :ok
  end

  defp drain_port(port) do
    receive do
      {^port, _} -> drain_port(port)
    after
      0 -> :ok
    end
  end

  defp resolve_kido_bin(opts) do
    candidate = Keyword.get(opts, :kido_bin) || System.get_env("KIDO_BIN") || "kido"

    cond do
      Path.type(candidate) == :absolute and File.regular?(candidate) ->
        {:ok, candidate}

      found = System.find_executable(candidate) ->
        {:ok, found}

      true ->
        {:error, {:kido_not_found, candidate}}
    end
  end

  defp validate_opt_ref(nil), do: :ok
  defp validate_opt_ref(""), do: :ok
  defp validate_opt_ref(val), do: validate_ref(val)

  defp validate_disk_mode(nil), do: :ok
  defp validate_disk_mode(""), do: :ok
  defp validate_disk_mode(m) when m in @valid_disk_modes, do: :ok
  defp validate_disk_mode(m), do: {:error, {:invalid_disk_mode, m}}

  defp validate_isolation(nil), do: :ok
  defp validate_isolation(""), do: :ok
  defp validate_isolation(i) when i in @valid_isolations, do: :ok
  defp validate_isolation(i), do: {:error, {:invalid_isolation, i}}

  defp validate_network(nil), do: :ok
  defp validate_network(""), do: :ok
  defp validate_network(n) when n in ["default", "bridge", "none"], do: :ok
  defp validate_network(n), do: validate_ref(n)

  defp validate_argv([]), do: {:error, :empty_argv}

  defp validate_argv([first | _] = argv) do
    valid? =
      is_binary(first) and first != "" and
        Enum.all?(argv, fn item -> is_binary(item) and not String.contains?(item, <<0>>) end)

    if valid?, do: :ok, else: {:error, :invalid_argv}
  end

  defp normalize_env(env) when is_map(env) do
    env
    |> Enum.map(fn {k, v} -> "#{k}=#{v}" end)
    |> normalize_env()
  end

  defp normalize_env(env) when is_list(env) do
    valid? =
      Enum.all?(env, fn entry ->
        is_binary(entry) and not String.contains?(entry, <<0>>) and
          case String.split(entry, "=", parts: 2) do
            [k, _v] -> Regex.match?(@env_key_re, k)
            _ -> false
          end
      end)

    if valid?, do: {:ok, env}, else: {:error, :invalid_env}
  end

  defp normalize_env(_), do: {:error, :invalid_env}

  defp add_opt(args, _flag, nil), do: args
  defp add_opt(args, _flag, ""), do: args
  defp add_opt(args, flag, val), do: args ++ [flag, to_string(val)]

  defp add_flag(args, flag, true), do: args ++ [flag]
  defp add_flag(args, _flag, _), do: args
end
