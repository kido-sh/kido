# Copyright (c) 2026 The kido authors
# SPDX-License-Identifier: Apache-2.0

defmodule KidoSandbox.Application do
  @moduledoc """
  OTP application supervisor for KidoSandbox.

  By default the supervisor starts cleanly with no pool unless configured via
  application env (`config :kido_sandbox, start_pool: true, snapshot: "warm"`),
  or callers can supervise `{KidoSandbox.Pool, opts}` directly in their own tree.
  """

  use Application

  @impl true
  def start(_type, _args) do
    children =
      if Application.get_env(:kido_sandbox, :start_pool, false) do
        pool_opts = Application.get_env(:kido_sandbox, :pool_opts, [])
        [{KidoSandbox.Pool, pool_opts}]
      else
        []
      end

    Supervisor.start_link(children, strategy: :one_for_one, name: KidoSandbox.Supervisor)
  end
end
