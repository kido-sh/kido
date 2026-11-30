# Copyright (c) 2026 The kido authors
# SPDX-License-Identifier: Apache-2.0

defmodule KidoSandbox.JSON do
  @moduledoc """
  Zero-dependency RFC 8259 JSON encoder and decoder.

  Uses Elixir 1.18+ built-in `JSON` when available, falls back to `Jason` if
  present in a host application, and otherwise uses a hardened pure-Elixir
  RFC 8259 codec with strict validation and bounded nesting depth.
  """

  @max_depth 128
  @number_re ~r/\A-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?\z/

  defguardp is_hex(c)
            when c in ?0..?9 or c in ?a..?f or c in ?A..?F

  @spec encode(term()) :: {:ok, binary()} | {:error, term()}
  def encode(term) do
    cond do
      Code.ensure_loaded?(JSON) and function_exported?(JSON, :encode!, 1) ->
        {:ok, apply(JSON, :encode!, [term])}

      Code.ensure_loaded?(Jason) and function_exported?(Jason, :encode, 1) ->
        apply(Jason, :encode, [term])

      true ->
        encode_fallback(term)
    end
  rescue
    e -> {:error, e}
  end

  @spec decode(binary()) :: {:ok, term()} | {:error, term()}
  def decode(bin) when is_binary(bin) do
    cond do
      Code.ensure_loaded?(JSON) and function_exported?(JSON, :decode, 1) ->
        apply(JSON, :decode, [bin])

      Code.ensure_loaded?(Jason) and function_exported?(Jason, :decode, 1) ->
        apply(Jason, :decode, [bin])

      true ->
        decode_fallback(bin)
    end
  rescue
    e -> {:error, e}
  end

  @doc false
  def encode_fallback(term) do
    {:ok, IO.iodata_to_binary(do_encode(term))}
  rescue
    e -> {:error, e}
  end

  @doc false
  def decode_fallback(bin) when is_binary(bin) do
    case parse_value(skip_ws(bin), 0) do
      {:ok, val, rest} ->
        case skip_ws(rest) do
          "" -> {:ok, val}
          _ -> {:error, :trailing_garbage}
        end

      {:error, reason} ->
        {:error, reason}
    end
  rescue
    e -> {:error, e}
  end

  defp do_encode(nil), do: "null"
  defp do_encode(true), do: "true"
  defp do_encode(false), do: "false"
  defp do_encode(n) when is_integer(n), do: Integer.to_string(n)
  defp do_encode(f) when is_float(f), do: Float.to_string(f)
  defp do_encode(a) when is_atom(a), do: encode_string(Atom.to_string(a))
  defp do_encode(s) when is_binary(s), do: encode_string(s)

  defp do_encode(list) when is_list(list) do
    inner = list |> Enum.map(&do_encode/1) |> Enum.intersperse(",")
    ["[", inner, "]"]
  end

  defp do_encode(map) when is_map(map) do
    inner =
      map
      |> Enum.map(fn {k, v} ->
        key = if is_atom(k), do: Atom.to_string(k), else: to_string(k)
        [encode_string(key), ":", do_encode(v)]
      end)
      |> Enum.intersperse(",")

    ["{", inner, "}"]
  end

  defp encode_string(bin), do: ["\"", escape_bytes(bin), "\""]

  defp escape_bytes(<<>>), do: []
  defp escape_bytes(<<?", rest::binary>>), do: [~S(\") | escape_bytes(rest)]
  defp escape_bytes(<<?\\, rest::binary>>), do: [~S(\\) | escape_bytes(rest)]
  defp escape_bytes(<<?\b, rest::binary>>), do: [~S(\b) | escape_bytes(rest)]
  defp escape_bytes(<<?\f, rest::binary>>), do: [~S(\f) | escape_bytes(rest)]
  defp escape_bytes(<<?\n, rest::binary>>), do: [~S(\n) | escape_bytes(rest)]
  defp escape_bytes(<<?\r, rest::binary>>), do: [~S(\r) | escape_bytes(rest)]
  defp escape_bytes(<<?\t, rest::binary>>), do: [~S(\t) | escape_bytes(rest)]

  defp escape_bytes(<<c, rest::binary>>) when c < 0x20 do
    hex = c |> Integer.to_string(16) |> String.pad_leading(4, "0")
    ["\\u", hex | escape_bytes(rest)]
  end

  defp escape_bytes(<<c::utf8, rest::binary>>), do: [<<c::utf8>> | escape_bytes(rest)]

  defp skip_ws(<<c, rest::binary>>) when c in [?\s, ?\t, ?\n, ?\r], do: skip_ws(rest)
  defp skip_ws(rest), do: rest

  defp parse_value(_bin, depth) when depth > @max_depth, do: {:error, :max_depth_exceeded}
  defp parse_value(<<?{, rest::binary>>, depth), do: parse_object_start(skip_ws(rest), depth + 1)
  defp parse_value(<<?[, rest::binary>>, depth), do: parse_array_start(skip_ws(rest), depth + 1)
  defp parse_value(<<?", rest::binary>>, _depth), do: parse_string(rest, [])
  defp parse_value(<<"true", rest::binary>>, _depth), do: {:ok, true, rest}
  defp parse_value(<<"false", rest::binary>>, _depth), do: {:ok, false, rest}
  defp parse_value(<<"null", rest::binary>>, _depth), do: {:ok, nil, rest}

  defp parse_value(<<c, _::binary>> = bin, _depth) when c == ?- or c in ?0..?9 do
    parse_number(bin)
  end

  defp parse_value(_, _depth), do: {:error, :invalid_json}

  defp parse_object_start(_bin, depth) when depth > @max_depth, do: {:error, :max_depth_exceeded}
  defp parse_object_start(<<?}, rest::binary>>, _depth), do: {:ok, %{}, rest}
  defp parse_object_start(bin, depth), do: parse_object_member(bin, %{}, depth)

  defp parse_object_member(<<?", rest::binary>>, acc, depth) do
    with {:ok, key, after_key} <- parse_string(rest, []),
         <<?:, after_colon::binary>> <- skip_ws(after_key),
         {:ok, val, after_val} <- parse_value(skip_ws(after_colon), depth) do
      next_acc = Map.put(acc, key, val)

      case skip_ws(after_val) do
        <<?,, more::binary>> ->
          case skip_ws(more) do
            <<?}, _::binary>> -> {:error, :trailing_comma}
            next_bin -> parse_object_member(next_bin, next_acc, depth)
          end

        <<?}, more::binary>> ->
          {:ok, next_acc, more}

        _ ->
          {:error, :invalid_object}
      end
    else
      {:error, reason} -> {:error, reason}
      _ -> {:error, :invalid_object}
    end
  end

  defp parse_object_member(_, _acc, _depth), do: {:error, :invalid_object}

  defp parse_array_start(_bin, depth) when depth > @max_depth, do: {:error, :max_depth_exceeded}
  defp parse_array_start(<<?], rest::binary>>, _depth), do: {:ok, [], rest}
  defp parse_array_start(bin, depth), do: parse_array_elem(bin, [], depth)

  defp parse_array_elem(bin, acc, depth) do
    case parse_value(bin, depth) do
      {:ok, val, after_val} ->
        next_acc = [val | acc]

        case skip_ws(after_val) do
          <<?,, more::binary>> ->
            case skip_ws(more) do
              <<?], _::binary>> -> {:error, :trailing_comma}
              next_bin -> parse_array_elem(next_bin, next_acc, depth)
            end

          <<?], more::binary>> ->
            {:ok, Enum.reverse(next_acc), more}

          _ ->
            {:error, :invalid_array}
        end

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp parse_string(<<?", rest::binary>>, acc) do
    {:ok, IO.iodata_to_binary(Enum.reverse(acc)), rest}
  end

  defp parse_string(<<?\\, esc, rest::binary>>, acc) do
    case esc do
      ?" -> parse_string(rest, [?" | acc])
      ?\\ -> parse_string(rest, [?\\ | acc])
      ?/ -> parse_string(rest, [?/ | acc])
      ?b -> parse_string(rest, [?\b | acc])
      ?f -> parse_string(rest, [?\f | acc])
      ?n -> parse_string(rest, [?\n | acc])
      ?r -> parse_string(rest, [?\r | acc])
      ?t -> parse_string(rest, [?\t | acc])
      ?u -> parse_unicode_escape(rest, acc)
      _ -> {:error, :invalid_escape}
    end
  end

  defp parse_string(<<c, _::binary>>, _acc) when c < 0x20, do: {:error, :unescaped_control}

  defp parse_string(<<c::utf8, rest::binary>>, acc) do
    parse_string(rest, [<<c::utf8>> | acc])
  end

  defp parse_string(_, _), do: {:error, :unterminated_string}

  defp parse_unicode_escape(<<a, b, c, d, rest::binary>>, acc)
       when is_hex(a) and is_hex(b) and is_hex(c) and is_hex(d) do
    cp = String.to_integer(<<a, b, c, d>>, 16)

    cond do
      cp in 0xD800..0xDBFF ->
        case rest do
          <<"\\u", la, lb, lc, ld, tail::binary>>
          when is_hex(la) and is_hex(lb) and is_hex(lc) and is_hex(ld) ->
            low = String.to_integer(<<la, lb, lc, ld>>, 16)

            if low in 0xDC00..0xDFFF do
              combined = 0x10000 + Bitwise.bsl(cp - 0xD800, 10) + (low - 0xDC00)
              parse_string(tail, [<<combined::utf8>> | acc])
            else
              {:error, :invalid_surrogate}
            end

          _ ->
            {:error, :invalid_surrogate}
        end

      cp in 0xDC00..0xDFFF ->
        {:error, :invalid_surrogate}

      true ->
        parse_string(rest, [<<cp::utf8>> | acc])
    end
  end

  defp parse_unicode_escape(_, _), do: {:error, :invalid_unicode_escape}

  defp parse_number(bin) do
    {num_str, rest} = take_number_chars(bin, [])

    if not Regex.match?(@number_re, num_str) do
      {:error, :invalid_number}
    else
      if String.contains?(num_str, [".", "e", "E"]) do
        case Float.parse(num_str) do
          {f, ""} -> {:ok, f, rest}
          _ -> {:error, :invalid_number}
        end
      else
        case Integer.parse(num_str) do
          {i, ""} -> {:ok, i, rest}
          _ -> {:error, :invalid_number}
        end
      end
    end
  end

  defp take_number_chars(<<c, rest::binary>>, acc)
       when c in [?-, ?+, ?., ?e, ?E] or c in ?0..?9 do
    take_number_chars(rest, [c | acc])
  end

  defp take_number_chars(rest, acc) do
    {IO.iodata_to_binary(Enum.reverse(acc)), rest}
  end
end
