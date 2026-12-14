// Disposable fixture adapter only. Every operation uses the installed package.
using Aether.ProtocolQ;

try
{
    var channel = new Channel(new Peer(args[0], args[1]), new Peer(args[2], args[3]),
                              Enum.Parse<Layout>(args[4], true));
    Suite suite = Enum.Parse<Suite>(args[5], true);
    string action = args[6], key = args[7], source = args[8], output = args[9];
    byte[]? psk = args.Length == 11 ? File.ReadAllBytes(args[10]) : null;
    switch (action)
    {
        case "seal": Console.Write(channel.SealFile(source, output, key, suite, psk)); break;
        case "open": Console.Write(channel.OpenFile(source, output, key, suite, psk)); break;
        case "seal-bytes": Console.OpenStandardOutput().Write(channel.SealBytes(File.ReadAllBytes(source), key, suite, psk)); break;
        case "open-bytes": Console.OpenStandardOutput().Write(channel.OpenBytes(File.ReadAllBytes(source), key, suite, psk)); break;
        default: return 3;
    }
    return 0;
}
catch (DeliveryRefused e)
{
    Console.Error.Write(e.Reason);
    return 2;
}
