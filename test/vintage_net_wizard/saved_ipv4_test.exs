defmodule VintageNetWizard.SavedIPv4Test do
  use ExUnit.Case, async: true

  alias VintageNet.IP.IPv4Config
  alias VintageNetWizard.SavedIPv4

  @static %{
    "method" => "static",
    "address" => "10.0.5.20",
    "netmask" => "255.255.255.0",
    "gateway" => "10.0.5.1",
    "name_servers" => ["10.0.5.1"]
  }

  # What VintageNet keeps of what was saved. It raises if it does not take it.
  defp applied(saved) do
    %{ipv4: ipv4} = IPv4Config.normalize(%{ipv4: read(Jason.encode!(saved))})
    ipv4
  end

  defp read(text) do
    path = Path.join(System.tmp_dir!(), "saved_ipv4_#{System.unique_integer([:positive])}")
    File.write!(path, text)
    on_exit(fn -> File.rm(path) end)
    SavedIPv4.read(path)
  end

  test "a static address, with everything it had" do
    assert applied(@static) == %{
             method: :static,
             address: {10, 0, 5, 20},
             prefix_length: 24,
             gateway: {10, 0, 5, 1},
             name_servers: [{10, 0, 5, 1}]
           }
  end

  test "the name servers, as a list or as one string" do
    two = [{10, 0, 5, 1}, {192, 0, 2, 53}]

    for saved <- [["10.0.5.1", "192.0.2.53"], "10.0.5.1,192.0.2.53", "10.0.5.1, 192.0.2.53"] do
      assert applied(%{@static | "name_servers" => saved}).name_servers == two
    end

    assert applied(%{@static | "name_servers" => "10.0.5.1"}).name_servers == [{10, 0, 5, 1}]
  end

  test "public name servers, if none were saved" do
    for saved <- ["", [], nil] do
      assert applied(%{@static | "name_servers" => saved}).name_servers ==
               [{8, 8, 8, 8}, {8, 8, 4, 4}]
    end
  end

  test "the mask that was saved, and not always a /24" do
    for {mask, prefix_length} <- [
          {"255.0.0.0", 8},
          {"255.255.0.0", 16},
          {"255.255.254.0", 23},
          {"255.255.255.0", 24},
          {"255.255.255.128", 25},
          {"255.255.255.252", 30}
        ] do
      assert applied(%{@static | "netmask" => mask}).prefix_length == prefix_length
    end
  end

  test "a mask that would leave the box without its gateway is a /24, as before" do
    for mask <- ["255.255.255.255", "255.255.255.254", "255.255.255.1", "0.0.0.0", "24", "", nil] do
      assert applied(%{@static | "netmask" => mask}).prefix_length == 24
    end
  end

  test "DHCP, when that is what was saved or there is nothing that can be read" do
    assert read(~s({"method":"dhcp"})) == %{method: :dhcp}
    assert read(~s({"method":"static","addr)) == %{method: :dhcp}
    assert read("") == %{method: :dhcp}
    assert SavedIPv4.read("/tmp/nothing_here") == %{method: :dhcp}
  end
end
