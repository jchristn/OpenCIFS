namespace Sample.OpenCifsServer
{
    using System.Text.Json.Serialization;

    /// <summary>
    /// Source-generated JSON metadata for <see cref="SampleServerConfiguration"/>, so the sample
    /// reads and writes its configuration file without reflection (trim and native AOT safe).
    /// Property names match case-insensitively, output is indented, and enums are written as strings.
    /// </summary>
    [JsonSourceGenerationOptions(PropertyNameCaseInsensitive = true, WriteIndented = true, UseStringEnumConverter = true)]
    [JsonSerializable(typeof(SampleServerConfiguration))]
    internal sealed partial class SampleServerJsonContext : JsonSerializerContext
    {
    }
}
