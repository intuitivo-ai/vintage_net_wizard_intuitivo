defmodule VintageNetWizard.SavedIPv4 do
  @moduledoc """
  The IPv4 settings that the WiFi goes back to when the setup access point goes off
  """

  alias VintageNet.IP

  @path "/root/config_wifi.txt"

  # What every mask was treated as before. It stays for what is not a mask, and for the /31 and
  # /32 ones, which leave a WiFi client without its gateway.
  @default_prefix_length 24
  @prefix_lengths 8..30

  # For settings that were saved without any: no name could be resolved.
  @default_name_servers ["8.8.8.8", "8.8.4.4"]

  @doc """
  The saved settings the way VintageNet wants them, or DHCP if there are none

  The name servers can be a list, which is how this library saves them, or one string with
  commas, which is how other programs do.
  """
  @spec read(Path.t()) :: map()
  def read(path \\ @path) do
    with {:ok, text} <- File.read(path),
         {:ok, %{"method" => "static"} = saved} <- Jason.decode(text) do
      %{
        method: :static,
        address: saved["address"],
        prefix_length: prefix_length(saved["netmask"]),
        gateway: saved["gateway"],
        name_servers: name_servers(saved["name_servers"])
      }
    else
      _no_static_settings -> %{method: :dhcp}
    end
  end

  defp prefix_length(netmask) do
    with {:ok, mask} <- IP.ip_to_tuple(netmask),
         {:ok, prefix_length} when prefix_length in @prefix_lengths <-
           IP.subnet_mask_to_prefix_length(mask) do
      prefix_length
    else
      _not_usable -> @default_prefix_length
    end
  end

  defp name_servers(text) when is_binary(text),
    do: text |> String.split([",", " "], trim: true) |> name_servers()

  defp name_servers([_ | _] = list), do: list
  defp name_servers(_none), do: @default_name_servers
end
