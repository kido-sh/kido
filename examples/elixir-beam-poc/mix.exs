# Copyright (c) 2026 The kido authors
# SPDX-License-Identifier: Apache-2.0

defmodule KidoSandbox.MixProject do
  use Mix.Project

  def project do
    [
      app: :kido_sandbox,
      version: "0.8.0",
      elixir: "~> 1.15",
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      description:
        "Hardware-isolated multi-tenant untrusted code execution for Elixir/BEAM via Kido microVMs"
    ]
  end

  def application do
    [
      extra_applications: [:logger],
      mod: {KidoSandbox.Application, []}
    ]
  end

  defp deps do
    # Zero external Hex dependencies required for the core PoC.
    []
  end
end
