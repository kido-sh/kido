# Copyright (c) 2026 The kido authors
# SPDX-License-Identifier: Apache-2.0

defmodule KidoSandbox.Pool do
  @moduledoc """
  OTP GenServer managing a warm Kido snapshot, concurrency semaphore, latency
  telemetry (`fork_us`, `exec_us`, `total_us`), and automatic zombie VM reaping
  when caller processes crash, time out during checkout, or the supervisor shuts down.
  """

  use GenServer, shutdown: 15_000
  require Logger

  alias KidoSandbox.{CLI, DaemonClient}

  @def_concurrency 16
  @max_samples 256
  @reap_budget_ms 10_000
  @def_network "none"
  @def_isolation "strict"
  @def_disk_mode "ephemeral"
  @def_disk_quota "256M"
  @def_ram_budget "64M"

  @type pool_ref :: GenServer.server()

  def start_link(opts) do
    name = Keyword.get(opts, :name)
    gen_opts = if name, do: [name: name], else: []
    GenServer.start_link(__MODULE__, opts, gen_opts)
  end

  @doc """
  Acquires a concurrency slot and pool configuration, monitoring the caller pid
  so any abnormal crash reaps its leased microVM automatically.
  Safe against checkout timeouts: cancels queued waiter or releases late lease.
  """
  @spec checkout(pool_ref(), timeout()) :: {:ok, reference(), map()} | {:error, term()}
  def checkout(pool, timeout \\ 15_000) do
    req_ref = make_ref()

    try do
      GenServer.call(pool, {:checkout, req_ref}, timeout)
    catch
      :exit, {:timeout, _} ->
        GenServer.cast(pool, {:cancel_checkout, req_ref})
        {:error, :checkout_timeout}
    end
  end

  @doc """
  Associates a forked microVM sandbox ID with an active lease owned by the caller PID.
  """
  @spec register_vm(pool_ref(), reference(), String.t()) :: :ok | {:error, term()}
  def register_vm(pool, lease_ref, sandbox_id)
      when is_reference(lease_ref) and is_binary(sandbox_id) do
    with :ok <- CLI.validate_ref(sandbox_id) do
      GenServer.call(pool, {:register_vm, lease_ref, sandbox_id})
    end
  end

  @doc """
  Releases a concurrency slot after the caller has destroyed its microVM,
  recording telemetry metrics (`fork_us`, `exec_us`, `total_us`, `transport`).
  """
  @spec checkin(pool_ref(), reference(), map()) :: :ok
  def checkin(pool, lease_ref, metrics \\ %{}) when is_reference(lease_ref) and is_map(metrics) do
    GenServer.cast(pool, {:checkin, lease_ref, metrics})
  end

  @doc """
  Returns current pool occupancy, counters, and latency percentiles.
  """
  @spec stats(pool_ref()) :: map()
  def stats(pool) do
    GenServer.call(pool, :stats)
  end

  @impl true
  def init(opts) do
    Process.flag(:trap_exit, true)

    snapshot = Keyword.get(opts, :snapshot)
    network = Keyword.get(opts, :network, @def_network)
    isolation = Keyword.get(opts, :isolation, @def_isolation)
    disk_mode = Keyword.get(opts, :disk_mode, @def_disk_mode)
    disk_quota = Keyword.get(opts, :disk_quota, @def_disk_quota)
    disk_ram_budget = Keyword.get(opts, :disk_ram_budget, @def_ram_budget)
    max_conc = Keyword.get(opts, :max_concurrency, @def_concurrency)

    with :ok <- CLI.validate_ref(snapshot),
         :ok <- CLI.validate_network(network),
         :ok <- CLI.validate_isolation(isolation),
         :ok <- CLI.validate_disk_mode(disk_mode),
         :ok <- CLI.validate_byte_size(:disk_quota, disk_quota),
         :ok <- CLI.validate_byte_size(:disk_ram_budget, disk_ram_budget),
         :ok <- validate_concurrency(max_conc) do
      kido_home = Keyword.get(opts, :kido_home) || DaemonClient.default_home()
      socket_path = Keyword.get(opts, :socket_path) || DaemonClient.socket_path(kido_home)

      cfg = %{
        snapshot: snapshot,
        kido_home: kido_home,
        kido_bin: Keyword.get(opts, :kido_bin),
        socket_path: socket_path,
        use_daemon: Keyword.get(opts, :use_daemon, true),
        network: network,
        isolation: isolation,
        disk_mode: disk_mode,
        disk_quota: disk_quota,
        disk_ram_budget: disk_ram_budget
      }

      state = %{
        cfg: cfg,
        max_concurrency: max_conc,
        active: %{},
        waiters: :queue.new(),
        total_evals: 0,
        daemon_forks: 0,
        cli_forks: 0,
        timeouts: 0,
        errors: 0,
        reaped_zombies: 0,
        samples: []
      }

      if Keyword.get(opts, :prewarm, true) and cfg.use_daemon do
        send(self(), :prewarm)
      end

      {:ok, state}
    else
      {:error, reason} -> {:stop, {:invalid_config, reason}}
    end
  end

  defp validate_concurrency(n) when is_integer(n) and n >= 1, do: :ok
  defp validate_concurrency(n), do: {:error, {:invalid_max_concurrency, n}}

  @impl true
  def handle_call({:checkout, req_ref}, {caller_pid, _tag} = from, state) do
    if map_size(state.active) < state.max_concurrency do
      lease_ref = Process.monitor(caller_pid)
      next_state = put_active_lease(state, lease_ref, caller_pid, req_ref)
      {:reply, {:ok, lease_ref, state.cfg}, next_state}
    else
      waiter_mon = Process.monitor(caller_pid)
      waiters = :queue.in({from, caller_pid, waiter_mon, req_ref}, state.waiters)
      {:noreply, %{state | waiters: waiters}}
    end
  end

  def handle_call({:register_vm, lease_ref, sandbox_id}, {caller_pid, _tag}, state) do
    case Map.get(state.active, lease_ref) do
      nil ->
        {:reply, {:error, :unknown_lease}, state}

      %{pid: ^caller_pid} = entry ->
        updated = Map.put(entry, :sandbox_id, sandbox_id)
        {:reply, :ok, %{state | active: Map.put(state.active, lease_ref, updated)}}

      _other ->
        {:reply, {:error, :unauthorized_lease}, state}
    end
  end

  def handle_call(:stats, _from, state) do
    fork_vals = Enum.map(state.samples, & &1.fork_us)
    exec_vals = Enum.map(state.samples, & &1.exec_us)
    total_vals = Enum.map(state.samples, & &1.total_us)

    reply = %{
      snapshot: state.cfg.snapshot,
      max_concurrency: state.max_concurrency,
      active_vms: map_size(state.active),
      waiting_callers: :queue.len(state.waiters),
      total_evals: state.total_evals,
      daemon_forks: state.daemon_forks,
      cli_forks: state.cli_forks,
      timeouts: state.timeouts,
      errors: state.errors,
      reaped_zombies: state.reaped_zombies,
      fork_us_p50: percentile(fork_vals, 50),
      fork_us_p99: percentile(fork_vals, 99),
      exec_us_p50: percentile(exec_vals, 50),
      total_us_p50: percentile(total_vals, 50),
      total_us_p99: percentile(total_vals, 99)
    }

    {:reply, reply, state}
  end

  @impl true
  def handle_cast({:checkin, lease_ref, metrics}, state) do
    case Map.pop(state.active, lease_ref) do
      {nil, _active} ->
        {:noreply, state}

      {_entry, rest_active} ->
        Process.demonitor(lease_ref, [:flush])

        next_state =
          %{state | active: rest_active}
          |> record_metrics(metrics)
          |> dispatch_next_waiter()

        {:noreply, next_state}
    end
  end

  def handle_cast({:cancel_checkout, req_ref}, state) do
    case pop_waiter_by_req(state.waiters, req_ref) do
      {:found, waiter_mon, rest_q} ->
        Process.demonitor(waiter_mon, [:flush])
        {:noreply, %{state | waiters: rest_q}}

      :not_found ->
        # Request may have just been granted right as caller's GenServer.call timed out.
        case find_active_by_req(state.active, req_ref) do
          {lease_ref, entry} ->
            Process.demonitor(lease_ref, [:flush])
            rest_active = Map.delete(state.active, lease_ref)

            reaped =
              case entry.sandbox_id do
                id when is_binary(id) and id != "" ->
                  spawn_reaper(id, state.cfg)
                  1

                _ ->
                  0
              end

            next_state =
              %{state | active: rest_active, reaped_zombies: state.reaped_zombies + reaped}
              |> dispatch_next_waiter()

            {:noreply, next_state}

          nil ->
            {:noreply, state}
        end
    end
  end

  @impl true
  def handle_info(:prewarm, state) do
    cfg = state.cfg

    Task.start(fn ->
      _ = DaemonClient.prewarm(cfg.snapshot, socket_path: cfg.socket_path, kido_home: cfg.kido_home)
    end)

    {:noreply, state}
  end

  def handle_info({:DOWN, ref, :process, _pid, _reason}, state) do
    case Map.pop(state.active, ref) do
      {nil, _active} ->
        {:noreply, drop_waiter_by_mon(state, ref)}

      {entry, rest_active} ->
        reaped =
          case entry.sandbox_id do
            id when is_binary(id) and id != "" ->
              spawn_reaper(id, state.cfg)
              1

            _ ->
              0
          end

        next_state =
          %{state | active: rest_active, reaped_zombies: state.reaped_zombies + reaped}
          |> dispatch_next_waiter()

        {:noreply, next_state}
    end
  end

  def handle_info(_msg, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, state) do
    # Reap all active microVMs concurrently within a bounded budget shorter than shutdown (15s).
    ids =
      for {_ref, %{sandbox_id: id}} <- state.active, is_binary(id) and id != "" do
        id
      end

    reap_concurrently(ids, state.cfg, @reap_budget_ms)
    :ok
  end

  defp put_active_lease(state, lease_ref, caller_pid, req_ref) do
    entry = %{
      pid: caller_pid,
      req_ref: req_ref,
      sandbox_id: nil,
      started_at: System.monotonic_time(:microsecond)
    }

    %{state | active: Map.put(state.active, lease_ref, entry)}
  end

  defp dispatch_next_waiter(state) do
    case :queue.out(state.waiters) do
      {:empty, _} ->
        state

      {{:value, {from, caller_pid, waiter_mon, req_ref}}, rest_q} ->
        # Reuse waiter_mon directly as lease_ref (safe for local AND remote PIDs;
        # BEAM delivers {:DOWN, waiter_mon, ..., :noproc} if caller died).
        next_state =
          %{state | waiters: rest_q}
          |> put_active_lease(waiter_mon, caller_pid, req_ref)

        GenServer.reply(from, {:ok, waiter_mon, next_state.cfg})
        next_state
    end
  end

  defp pop_waiter_by_req(waiters, req_ref) do
    list = :queue.to_list(waiters)

    case Enum.split_with(list, fn {_from, _pid, _mon, r} -> r == req_ref end) do
      {[{_from, _pid, mon, _r} | _], rest} -> {:found, mon, :queue.from_list(rest)}
      {[], _} -> :not_found
    end
  end

  defp find_active_by_req(active, req_ref) do
    Enum.find(active, fn {_ref, entry} -> entry.req_ref == req_ref end)
  end

  defp drop_waiter_by_mon(state, mon_ref) do
    list =
      state.waiters
      |> :queue.to_list()
      |> Enum.reject(fn {_from, _pid, ref, _req} -> ref == mon_ref end)

    %{state | waiters: :queue.from_list(list)}
  end

  defp reap_concurrently([], _cfg, _budget_ms), do: :ok

  defp reap_concurrently(ids, cfg, budget_ms) do
    deadline = System.monotonic_time(:millisecond) + budget_ms

    refs =
      Enum.map(ids, fn id ->
        {_pid, ref} = spawn_monitor(fn -> _ = destroy_vm(id, cfg) end)
        ref
      end)

    wait_reapers(MapSet.new(refs), deadline)
  end

  defp wait_reapers(pending, deadline) do
    if MapSet.size(pending) == 0 do
      :ok
    else
      rem_ms = deadline - System.monotonic_time(:millisecond)

      if rem_ms <= 0 do
        :ok
      else
        receive do
          {:DOWN, ref, :process, _pid, _reason} ->
            wait_reapers(MapSet.delete(pending, ref), deadline)
        after
          rem_ms -> :ok
        end
      end
    end
  end

  defp spawn_reaper(sandbox_id, cfg) do
    Task.start(fn ->
      case destroy_vm(sandbox_id, cfg) do
        :ok ->
          :ok

        {:error, reason} ->
          Logger.warning("KidoSandbox.Pool failed to reap zombie VM #{sandbox_id}: #{inspect(reason)}")
      end
    end)
  end

  defp destroy_vm(sandbox_id, cfg) do
    CLI.destroy(sandbox_id,
      force: true,
      kido_bin: cfg.kido_bin,
      kido_home: cfg.kido_home,
      timeout_ms: 5_000
    )
  end

  defp record_metrics(state, metrics) do
    fork_us = Map.get(metrics, :fork_us, 0)
    exec_us = Map.get(metrics, :exec_us, 0)
    total_us = Map.get(metrics, :total_us, 0)
    transport = Map.get(metrics, :transport)
    status = Map.get(metrics, :status, :ok)

    emit_telemetry(
      %{fork_us: fork_us, exec_us: exec_us, total_us: total_us},
      %{snapshot: state.cfg.snapshot, transport: transport, status: status}
    )

    sample = %{fork_us: fork_us, exec_us: exec_us, total_us: total_us}
    samples = Enum.take([sample | state.samples], @max_samples)

    %{
      state
      | total_evals: state.total_evals + 1,
        daemon_forks: state.daemon_forks + if(transport == :daemon, do: 1, else: 0),
        cli_forks: state.cli_forks + if(transport == :cli, do: 1, else: 0),
        timeouts: state.timeouts + if(status == :timeout, do: 1, else: 0),
        errors: state.errors + if(status == :error, do: 1, else: 0),
        samples: samples
    }
  end

  defp emit_telemetry(measurements, metadata) do
    if Code.ensure_loaded?(:telemetry) and function_exported?(:telemetry, :execute, 3) do
      apply(:telemetry, :execute, [[:kido_sandbox, :eval, :stop], measurements, metadata])
    end
  end

  defp percentile([], _p), do: 0

  defp percentile(values, p) do
    sorted = Enum.sort(values)
    idx = trunc(Float.ceil(p / 100 * length(sorted))) - 1
    Enum.at(sorted, max(0, min(idx, length(sorted) - 1)))
  end
end
