# Copyright (c) 2026 The kido authors
# SPDX-License-Identifier: Apache-2.0

defmodule KidoSandbox.CLI do
  @moduledoc """
  Safe Erlang Port wrapper around the `kido` executable.

  Always uses `Port.open({:spawn_executable, bin}, args: ...)` (direct `execve`
  argv arrays, never a shell) with strict input validation, wall-clock timeouts
  that cannot be starved by output floods, OS process termination on timeout,
  and bounded output capture.
  """

  alias KidoSandbox.DaemonClient

  @ref_re ~r/\A[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}\z/
  @env_key_re ~r/\A[A-Za-z_][A-Za-z0-9_]*\z/
  @user_re ~r/\A[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,62}(?::[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,62})?\z/
  @size_re ~r/\A[0-9]+[kKmMgGtT]?\z/
  @valid_disk_modes ["auto", "ephemeral", "persistent"]
  @valid_isolations ["standard", "strict"]
  @def_timeout_ms 30_000
  @def_max_out 1_048_576
  @max_workdir_len 4096
  @trunc_marker "\n[truncated]"

  @doc """
  Validates a container ID, sandbox name, or snapshot name.
  Rejects path traversal, trailing newlines, leading hyphens, and metacharacters.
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

  @spec validate_opt_ref(term()) :: :ok | {:error, {:invalid_ref, term()}}
  def validate_opt_ref(nil), do: :ok
  def validate_opt_ref(""), do: :ok
  def validate_opt_ref(val), do: validate_ref(val)

  @spec validate_disk_mode(term()) :: :ok | {:error, {:invalid_disk_mode, term()}}
  def validate_disk_mode(nil), do: :ok
  def validate_disk_mode(""), do: :ok
  def validate_disk_mode(m) when m in @valid_disk_modes, do: :ok
  def validate_disk_mode(m), do: {:error, {:invalid_disk_mode, m}}

  @spec validate_isolation(term()) :: :ok | {:error, {:invalid_isolation, term()}}
  def validate_isolation(nil), do: :ok
  def validate_isolation(""), do: :ok
  def validate_isolation(i) when i in @valid_isolations, do: :ok
  def validate_isolation(i), do: {:error, {:invalid_isolation, i}}

  @spec validate_network(term()) :: :ok | {:error, {:invalid_ref, term()}}
  def validate_network(nil), do: :ok
  def validate_network(""), do: :ok
  def validate_network(n) when n in ["default", "bridge", "none"], do: :ok
  def validate_network(n), do: validate_ref(n)

  @spec validate_byte_size(atom(), term()) :: :ok | {:error, {:invalid_byte_size, atom(), term()}}
  def validate_byte_size(_label, nil), do: :ok
  def validate_byte_size(_label, ""), do: :ok

  def validate_byte_size(label, val) when is_binary(val) do
    if Regex.match?(@size_re, val), do: :ok, else: {:error, {:invalid_byte_size, label, val}}
  end

  def validate_byte_size(label, val), do: {:error, {:invalid_byte_size, label, val}}

  @spec validate_workdir(term()) :: :ok | {:error, {:invalid_workdir, term()}}
  def validate_workdir(nil), do: :ok
  def validate_workdir(""), do: :ok

  def validate_workdir(dir) when is_binary(dir) do
    if byte_size(dir) <= @max_workdir_len and String.starts_with?(dir, "/") and
         not has_control_char?(dir) do
      :ok
    else
      {:error, {:invalid_workdir, dir}}
    end
  end

  def validate_workdir(dir), do: {:error, {:invalid_workdir, dir}}

  @spec validate_user(term()) :: :ok | {:error, {:invalid_user, term()}}
  def validate_user(nil), do: :ok
  def validate_user(""), do: :ok

  def validate_user(user) when is_binary(user) do
    if not String.contains?(user, "..") and Regex.match?(@user_re, user) do
      :ok
    else
      {:error, {:invalid_user, user}}
    end
  end

  def validate_user(user), do: {:error, {:invalid_user, user}}

  @doc """
  Executes `kido fork` via direct argv (fallback when `kido-d` is unreachable).
  """
  @spec fork(String.t(), keyword()) :: {:ok, String.t()} | {:error, term()}
  def fork(source, opts \\ []) do
    with :ok <- validate_ref(source),
         :ok <- validate_opt_ref(Keyword.get(opts, :name)),
         :ok <- validate_disk_mode(Keyword.get(opts, :disk_mode)),
         :ok <- validate_byte_size(:disk_ram_budget, Keyword.get(opts, :disk_ram_budget)),
         :ok <- validate_byte_size(:disk_quota, Keyword.get(opts, :disk_quota)),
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
          id =
            out
            |> String.trim()
            |> String.split("\n")
            |> List.last()
            |> to_string()
            |> String.trim()

          case validate_ref(id) do
            :ok -> {:ok, id}
            {:error, _} -> {:error, :invalid_fork_id}
          end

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
         :ok <- validate_workdir(Keyword.get(opts, :workdir)),
         :ok <- validate_user(Keyword.get(opts, :user)),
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

      os_pid =
        case Port.info(port, :os_pid) do
          {:os_pid, pid} when is_integer(pid) and pid > 0 -> pid
          _ -> nil
        end

      deadline = System.monotonic_time(:millisecond) + timeout_ms
      collect_port(port, os_pid, [], 0, false, max_out, deadline)
    end
  end

  defp collect_port(port, os_pid, chunks, size, truncated, max_out, deadline) do
    remaining = deadline - System.monotonic_time(:millisecond)

    # Check deadline BEFORE entering receive so a continuous stdout flood
    # cannot starve the after clause via BEAM receive ... after 0.
    if remaining <= 0 do
      terminate_port(port, os_pid)
      {:error, :timeout}
    else
      receive do
        {^port, {:data, data}} ->
          {next_chunks, next_size, next_trunc} =
            append_bounded(chunks, size, truncated, data, max_out)

          collect_port(port, os_pid, next_chunks, next_size, next_trunc, max_out, deadline)

        {^port, {:exit_status, status}} ->
          raw = chunks |> Enum.reverse() |> IO.iodata_to_binary()
          out = if truncated, do: raw <> @trunc_marker, else: raw
          {:ok, %{exit_code: status, output: out, truncated: truncated}}
      after
        remaining ->
          terminate_port(port, os_pid)
          {:error, :timeout}
      end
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

  defp terminate_port(port, os_pid) do
    if is_integer(os_pid) and os_pid > 0 do
      signal_os_pid(os_pid, "-TERM")
    end

    safe_close_port(port)
    drain_port(port)

    if is_integer(os_pid) and os_pid > 0 do
      Process.sleep(50)

      if signal_os_pid(os_pid, "-0") == 0 do
        signal_os_pid(os_pid, "-KILL")
      end
    end

    :ok
  end

  defp signal_os_pid(os_pid, sig) do
    case System.find_executable("kill") do
      nil ->
        1

      kill_bin ->
        port =
          Port.open({:spawn_executable, kill_bin}, [
            :binary,
            :exit_status,
            :stderr_to_stdout,
            {:args, [sig, Integer.to_string(os_pid)]}
          ])

        wait_helper_port(port, 500)
    end
  rescue
    _ -> 1
  end

  defp wait_helper_port(port, timeout_ms) do
    receive do
      {^port, {:data, _}} -> wait_helper_port(port, timeout_ms)
      {^port, {:exit_status, code}} -> code
    after
      timeout_ms ->
        safe_close_port(port)
        drain_port(port)
        1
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

  defp has_control_char?(<<>>), do: false
  defp has_control_char?(<<c, _::binary>>) when c < 0x20 or c == 0x7F, do: true
  defp has_control_char?(<<_, rest::binary>>), do: has_control_char?(rest)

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
