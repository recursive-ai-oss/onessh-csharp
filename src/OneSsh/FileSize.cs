namespace RecursiveAI.OneSsh;

/// <summary>The length of a file somebody named. <see cref="FileInfo.Length"/> can throw <see cref="OverflowException"/> on
/// Apple systems for some files; the size then comes from the open file, and a failure is an <see cref="IOException"/> like any
/// other trouble with a file.</summary>
internal static class FileSize
{
    public static long Of(FileInfo file)
    {
        try
        {
            return file.Length;
        }
        catch (OverflowException)
        {
            try
            {
                using var handle = File.OpenHandle(file.FullName);
                return RandomAccess.GetLength(handle);
            }
            catch (Exception ex) when (ex is OverflowException or NotSupportedException)
            {
                throw new IOException($"The size of {file.FullName} cannot be read.", ex);
            }
        }
    }
}
