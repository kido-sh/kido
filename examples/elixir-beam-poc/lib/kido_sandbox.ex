# Copyright (c) 2026 The kido authors
# SPDX-License-Identifier: Apache-2.0

defmodule KidoSandbox do
  @moduledoc """
  Hardware-isolated multi-tenant code evaluation for Elixir/BEAM applications.

  Each untrusted evaluation forks an ephemeral copy-on-write Kido microVM from
  a warm snapshot (sub-10ms over `kido-d` Unix domain socket), executes the
  code inside EL2 hardware virtualization with `network: "none"`, `isolation:
  "strict"`, and an ephemeral memory overlay quota, then destroys the microVM.
  """

  alias KidoSandbox.{CLI, DaemonClient, Pool}

  @def_timeout_ms 5_000
  @destroy_timeout_ms 5_000
  @def_max_out 1_048_576
  @def_network "none"
  @def_isolation "strict"
  @def_disk_mode "ephemeral"
  @def_disk_quota "256M"
  @def_ram_budget "64M"
  @def_stream_conc 16

  # Per-call options allowed when executing under a Pool; security boundary fields
  # (network, isolation, disk_mode, disk_quota, disk_ram_budget, snapshot, kido_bin)
  # are locked by the Pool configuration and cannot be loosened per call.
  @pool_caller_opts [:lang, :timeout_ms, :max_output_bytes, :env, :workdir, :user, :checkout_timeout_ms, :pool]

  @elixir_runner "Code.eval_string(Base.decode64!(hd(System.argv())))"
  @python_runner "import base64,sys; exec(compile(base64.b64decode(sys.argv[1]), '<sandbox>', 'exec'), {'__name__':'__main__'})"

  @doc """
  Evaluates untrusted Elixir or Python code inside an isolated ephemeral CoW
  Kido microVM forked from a warm snapshot, then destroys the microVM.
  """
  @spec eval_isolated(String.t(), keyword()) :: {:ok, map()} | {:error, term()}
  def eval_isolated(code, opts \\ []) when is_binary(code) do
    t_total_start = System.monotonic_time(:microsecond)
    lang = Keyword.get(opts, :lang, :elixir)
    pool = Keyword.get(opts, :pool)

    with {:ok, cmd_argv} <- build_runner_argv(lang, code),
         {:ok, lease, eff_opts} <- acquire_lease(pool, opts) do
      do_eval_leased(cmd_argv, lease, eff_opts, t_total_start)
    end
  end

  @doc """
  Concurrently fans out a list of untrusted code snippets across hardware-isolated
  Kido microVMs using `Task.async_stream/3`.
  """
  @spec fork_eval_many([String.t() | {atom(), String.t()} | map()], keyword()) ::
          [{:ok, map()} | {:error, term()}]
  def fork_eval_many(items, opts \\ []) when is_list(items) do
    max_conc = Keyword.get(opts, :max_concurrency, @def_stream_conc)
    item_timeout = Keyword.get(opts, :timeout_ms, @def_timeout_ms)
    stream_timeout = Keyword.get(opts, :stream_timeout_ms, item_timeout + 10_000)

    items
    |> Task.async_stream(
      fn item -> eval_item(item, opts) end,
      max_concurrency: max(1, max_conc),
      timeout: stream_timeout,
      on_timeout: :kill_task,
      ordered: true
    )
    |> Enum.map(fn
      {:ok, result} -> result
      {:exit, :timeout} -> {:error, :timeout}
      {:exit, reason} -> {:error, {:task_exit, reason}}
    end)
  end

  @doc """
  Rewinds an existing sandbox to `snapshot` atomically: forks a fresh microVM
  from `snapshot` first and only destroys `sandbox_id` after the replacement is live.
  """
  @spec rollback(String.t(), String.t(), keyword()) :: {:ok, map()} | {:error, term()}
  def rollback(sandbox_id, snapshot, opts \\ [])
      when is_binary(sandbox_id) and is_binary(snapshot) do
    with :ok <- CLI.validate_ref(sandbox_id),
         :ok <- CLI.validate_ref(snapshot) do
      t0 = System.monotonic_time(:microsecond)
      fork_opts = Keyword.put_new(opts, :rm, false)
      destroy_opts = destroy_opts_from(opts)

      with {:ok, new_id, transport} <- fork_vm(snapshot, fork_opts) do
        fork_us = System.monotonic_time(:microsecond) - t0

        case CLI.destroy(sandbox_id, destroy_opts) do
          :ok ->
            {:ok,
             %{
               id: new_id,
               previous_id: sandbox_id,
               snapshot: snapshot,
               fork_us: fork_us,
               transport: transport
             }}

          {:error, reason} ->
            _ = CLI.destroy(new_id, destroy_opts)
            {:error, {:rollback_destroy_old_failed, reason}}
        end
      end
    end
  end

  @doc """
  Creates a warm snapshot from a running sandbox.
  """
  @spec create_snapshot(String.t(), String.t(), keyword()) :: :ok | {:error, term()}
  def create_snapshot(sandbox_id, snap_name, opts \\ []) do
    CLI.create_snapshot(sandbox_id, snap_name, opts)
  end

  @doc """
  Returns live pool metrics (`fork_us_p50`, `exec_us_p50`, `reaped_zombies`, etc.).
  """
  @spec stats(Pool.pool_ref()) :: map()
  def stats(pool), do: Pool.stats(pool)

  defp eval_item(code, opts) when is_binary(code), do: eval_isolated(code, opts)
  defp eval_item({lang, code}, opts), do: eval_isolated(code, Keyword.put(opts, :lang, lang))

  defp eval_item(%{code: code} = item, opts) do
    outer_pool = Keyword.get(opts, :pool)

    merged =
      opts
      |> Keyword.put(:lang, Map.get(item, :lang, Keyword.get(opts, :lang, :elixir)))
      |> Keyword.merge(Map.get(item, :opts, []))
      |> maybe_pin_pool(outer_pool)

    eval_isolated(code, merged)
  end

  defp maybe_pin_pool(opts, nil), do: opts
  defp maybe_pin_pool(opts, pool), do: Keyword.put(opts, :pool, pool)

  defp build_runner_argv(:elixir, code) do
    b64 = Base.encode64(code)
    {:ok, ["elixir", "-e", @elixir_runner, "--", b64]}
  end

  defp build_runner_argv(:python, code) do
    b64 = Base.encode64(code)
    {:ok, ["python3", "-c", @python_runner, b64]}
  end

  defp build_runner_argv(lang, _code), do: {:error, {:unsupported_lang, lang}}

  defp acquire_lease(nil, opts) do
    case Keyword.get(opts, :snapshot) do
      snap when is_binary(snap) and snap != "" ->
        {:ok, nil, apply_defaults(opts)}

      _ ->
        {:error, :snapshot_required}
    end
  end

  defp acquire_lease(pool, opts) do
    checkout_ms = Keyword.get(opts, :checkout_timeout_ms, 15_000)

    case Pool.checkout(pool, checkout_ms) do
      {:ok, lease_ref, cfg} ->
        # Security policy fields come strictly from Pool config; caller opts only supply
        # safe per-invocation execution parameters.
        safe_caller_opts = Keyword.take(opts, @pool_caller_opts)

        merged =
          safe_caller_opts
          |> Keyword.merge(
            snapshot: cfg.snapshot,
            kido_home: cfg.kido_home,
            kido_bin: cfg.kido_bin,
            socket_path: cfg.socket_path,
            use_daemon: cfg.use_daemon,
            network: cfg.network,
            isolation: cfg.isolation,
            disk_mode: cfg.disk_mode,
            disk_quota: cfg.disk_quota,
            disk_ram_budget: cfg.disk_ram_budget,
            rm: true
          )
          |> apply_defaults()

        {:ok, {pool, lease_ref}, merged}

      {:error, _} = err ->
        err
    end
  end

  defp apply_defaults(opts) do
    opts
    |> Keyword.put_new(:timeout_ms, @def_timeout_ms)
    |> Keyword.put_new(:max_output_bytes, @def_max_out)
    |> Keyword.put_new(:network, @def_network)
    |> Keyword.put_new(:isolation, @def_isolation)
    |> Keyword.put_new(:disk_mode, @def_disk_mode)
    |> Keyword.put_new(:disk_quota, @def_disk_quota)
    |> Keyword.put_new(:disk_ram_budget, @def_ram_budget)
    |> Keyword.put_new(:use_daemon, true)
    |> Keyword.put_new(:rm, true)
  end

  defp destroy_opts_from(opts) do
    [
      force: true,
      kido_bin: Keyword.get(opts, :kido_bin),
      kido_home: Keyword.get(opts, :kido_home),
      timeout_ms: @destroy_timeout_ms
    ]
  end

  defp do_eval_leased(cmd_argv, lease, opts, t_total_start) do
    snapshot = Keyword.fetch!(opts, :snapshot)
    destroy_opts = destroy_opts_from(opts)
    metrics_key = {:kido_metrics, make_ref()}
    Process.put(metrics_key, %{fork_us: 0, exec_us: 0, status: :error})

    try do
      t_fork_start = System.monotonic_time(:microsecond)

      case fork_vm(snapshot, opts) do
        {:error, reason} ->
          fork_us = System.monotonic_time(:microsecond) - t_fork_start
          Process.put(metrics_key, %{fork_us: fork_us, exec_us: 0, status: :error})
          {:error, reason}

        {:ok, sandbox_id, transport} ->
          fork_us = System.monotonic_time(:microsecond) - t_fork_start
          Process.put(metrics_key, %{fork_us: fork_us, exec_us: 0, transport: transport, status: :error})

          try do
            :ok = maybe_register_vm(lease, sandbox_id)
            t_exec_start = System.monotonic_time(:microsecond)

            case CLI.exec(sandbox_id, cmd_argv, opts) do
              {:ok, exec_res} ->
                exec_us = System.monotonic_time(:microsecond) - t_exec_start
                total_us = System.monotonic_time(:microsecond) - t_total_start

                Process.put(metrics_key, %{
                  fork_us: fork_us,
                  exec_us: exec_us,
                  total_us: total_us,
                  transport: transport,
                  status: :ok
                })

                {:ok,
                 %{
                   sandbox_id: sandbox_id,
                   exit_code: exec_res.exit_code,
                   output: exec_res.output,
                   truncated: exec_res.truncated,
                   fork_us: fork_us,
                   exec_us: exec_us,
                   total_us: total_us,
                   transport: transport
                 }}

              {:error, :timeout} ->
                exec_us = System.monotonic_time(:microsecond) - t_exec_start
                Process.put(metrics_key, %{fork_us: fork_us, exec_us: exec_us, transport: transport, status: :timeout})
                {:error, :timeout}

              {:error, reason} ->
                exec_us = System.monotonic_time(:microsecond) - t_exec_start
                Process.put(metrics_key, %{fork_us: fork_us, exec_us: exec_us, transport: transport, status: :error})
                {:error, reason}
            end
          after
            _ = CLI.destroy(sandbox_id, destroy_opts)
          end
      end
    after
      raw = Process.delete(metrics_key) || %{}
      total_us = Map.get(raw, :total_us, System.monotonic_time(:microsecond) - t_total_start)
      release_lease(lease, Map.put(raw, :total_us, total_us))
    end
  end

  defp fork_vm(snapshot, opts) do
    if Keyword.get(opts, :use_daemon, true) do
      case DaemonClient.fork(snapshot, opts) do
        {:ok, %{id: id}} ->
          {:ok, id, :daemon}

        {:error, :daemon_unreachable} ->
          fork_via_cli(snapshot, opts)

        {:error, _} = err ->
          err
      end
    else
      fork_via_cli(snapshot, opts)
    end
  end

  defp fork_via_cli(snapshot, opts) do
    case CLI.fork(snapshot, opts) do
      {:ok, id} -> {:ok, id, :cli}
      {:error, _} = err -> err
    end
  end

  defp maybe_register_vm(nil, _id), do: :ok
  defp maybe_register_vm({pool, ref}, id), do: Pool.register_vm(pool, ref, id)

  defp release_lease(nil, _metrics), do: :ok
  defp release_lease({pool, ref}, metrics), do: Pool.checkin(pool, ref, metrics)
end
