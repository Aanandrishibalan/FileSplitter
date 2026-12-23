// File Splitter & Joiner - splits any file into encrypted parts and joins them back.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Forms;
using System.Reflection;

[assembly: AssemblyTitle("File Splitter & Joiner")]
[assembly: AssemblyProduct("File Splitter & Joiner")]
[assembly: AssemblyVersion("1.1.0.0")]
[assembly: AssemblyFileVersion("1.1.0.0")]

static class Core
{
    // Part layout: header (512 bytes) | header HMAC (32) | AES-256-CBC data | file HMAC (32)
    const int HeaderSize = 512, MacSize = 32, Buf = 1 << 20;
    public const int MaxParts = 9999;
    static readonly byte[] Magic = Encoding.ASCII.GetBytes("FSPLIT01");
    const string DefaultPassword = "FileSplitter-no-password";

    class Header
    {
        public byte[] SetId, Salt, Iv, NameIv, EncName, Raw;
        public int Index, Count;
        public long DataLength, TotalLength;
        public bool HasPassword;
    }

    static byte[] Random(int n)
    {
        byte[] b = new byte[n];
        using (var r = new RNGCryptoServiceProvider()) r.GetBytes(b);
        return b;
    }

    // PBKDF2-HMAC-SHA256, two 32-byte blocks: encryption key and MAC key.
    static void DeriveKeys(string password, byte[] salt, out byte[] enc, out byte[] mac)
    {
        if (string.IsNullOrEmpty(password)) password = DefaultPassword;
        using (var h = new HMACSHA256(Encoding.UTF8.GetBytes(password)))
        {
            enc = Block(h, salt, 1);
            mac = Block(h, salt, 2);
        }
    }

    static byte[] Block(HMACSHA256 h, byte[] salt, int n)
    {
        byte[] s = new byte[salt.Length + 4];
        Array.Copy(salt, s, salt.Length);
        s[s.Length - 1] = (byte)n;
        byte[] u = h.ComputeHash(s), t = (byte[])u.Clone();
        for (int i = 1; i < 200000; i++)
        {
            u = h.ComputeHash(u);
            for (int j = 0; j < t.Length; j++) t[j] ^= u[j];
        }
        return t;
    }

    static Aes NewAes(byte[] key, byte[] iv)
    {
        var a = Aes.Create();
        a.Key = key; a.IV = iv; a.Mode = CipherMode.CBC; a.Padding = PaddingMode.PKCS7;
        return a;
    }

    static long CipherLength(long plain) { return (plain / 16 + 1) * 16; }

    public static void Split(string source, string outDir, int parts, long partSize, string password,
                             Action<int> progress, Func<bool> cancel)
    {
        using (var input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            long total = input.Length;
            if (partSize > 0)
            {
                long n = Math.Max(1, total / partSize + (total % partSize == 0 ? 0 : 1));
                if (n > MaxParts) throw new Exception("That part size makes more than " + MaxParts + " parts. Use a bigger size.");
                parts = (int)n;
            }
            else
            {
                if (parts < 1 || parts > MaxParts) throw new Exception("Number of parts must be 1 to " + MaxParts + ".");
                if (total > 0 && parts > total) throw new Exception("The file is too small for that many parts.");
                partSize = total / parts + (total % parts == 0 ? 0 : 1);
                if (total == 0) parts = 1;
            }

            byte[] nameBytes = Encoding.UTF8.GetBytes(Path.GetFileName(source));
            if (CipherLength(nameBytes.Length) > 400) throw new Exception("The file name is too long. Rename it and try again.");

            Directory.CreateDirectory(outDir);
            string stem = Path.GetFileNameWithoutExtension(source);
            var finals = new List<string>();
            for (int i = 1; i <= parts; i++)
            {
                string p = Path.Combine(outDir, stem + ".part" + i.ToString("D4") + ".fsp");
                if (File.Exists(p)) throw new Exception("Part files already exist in this folder:\n" + p + "\nChoose an empty folder.");
                finals.Add(p);
            }

            byte[] setId = Random(16), salt = Random(16), encKey, macKey;
            DeriveKeys(password, salt, out encKey, out macKey);
            byte[] buffer = new byte[Buf];
            long done = 0;
            var written = new List<string>();
            bool ok = false;
            try
            {
                for (int i = 0; i < parts; i++)
                {
                    // Even split by count: spread the remainder so no part ends up negative.
                    long len = Math.Min(partSize, total - done);
                    var h = new Header { SetId = setId, Salt = salt, Iv = Random(16), NameIv = Random(16),
                        Index = i + 1, Count = parts, DataLength = len, TotalLength = total,
                        HasPassword = !string.IsNullOrEmpty(password) };
                    using (var a = NewAes(encKey, h.NameIv))
                    using (var e = a.CreateEncryptor())
                        h.EncName = e.TransformFinalBlock(nameBytes, 0, nameBytes.Length);
                    byte[] raw = Pack(h);

                    string temp = finals[i] + ".tmp";
                    written.Add(temp);
                    using (var output = new FileStream(temp, FileMode.Create, FileAccess.Write))
                    using (var mac = new HMACSHA256(macKey))
                    using (var a = NewAes(encKey, h.Iv))
                    using (var e = a.CreateEncryptor())
                    {
                        output.Write(raw, 0, raw.Length);
                        byte[] hm = mac.ComputeHash(raw);
                        output.Write(hm, 0, hm.Length);
                        mac.Initialize();
                        mac.TransformBlock(raw, 0, raw.Length, null, 0);
                        var tee = new MacStream(output, mac);
                        var cs = new CryptoStream(tee, e, CryptoStreamMode.Write);
                        long left = len;
                        while (left > 0)
                        {
                            if (cancel()) throw new OperationCanceledException();
                            int n = input.Read(buffer, 0, (int)Math.Min(left, buffer.Length));
                            if (n == 0) throw new Exception("The source file changed while splitting.");
                            cs.Write(buffer, 0, n);
                            left -= n; done += n;
                            progress((int)(total == 0 ? 100 : done * 100.0 / total));
                        }
                        cs.FlushFinalBlock();
                        mac.TransformFinalBlock(new byte[0], 0, 0);
                        output.Write(mac.Hash, 0, MacSize);
                    }
                }
                for (int i = 0; i < parts; i++)
                {
                    File.Move(finals[i] + ".tmp", finals[i]);
                    written.Add(finals[i]);
                }
                ok = true;
                progress(100);
            }
            finally
            {
                if (!ok) foreach (var f in written) try { File.Delete(f); } catch { }
            }
        }
    }

    // Restores the original file into outDir and returns its full path.
    public static string Join(string anyPart, string outDir, string password, bool overwrite,
                              Action<int> progress, Func<bool> cancel)
    {
        Header first = ReadHeader(anyPart);
        if (first == null) throw new Exception("This is not a part file made by this app.");
        if (first.HasPassword && string.IsNullOrEmpty(password)) throw new Exception("These parts need a password.");
        if (!first.HasPassword) password = "";

        // Find the siblings by the ID stored inside them, so renamed parts still work.
        var found = new Dictionary<int, string>();
        string folder = Path.GetDirectoryName(Path.GetFullPath(anyPart));
        foreach (var file in Directory.GetFiles(folder))
        {
            if (file.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase)) continue;
            Header h = null;
            try { h = ReadHeader(file); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            if (h != null && Same(h.SetId, first.SetId)) found[h.Index] = file;
        }
        var missing = new List<string>();
        for (int i = 1; i <= first.Count; i++) if (!found.ContainsKey(i)) missing.Add(i.ToString());
        if (missing.Count > 0) throw new Exception("Missing part number(s): " + string.Join(", ", missing.ToArray()) +
            "\nPut all " + first.Count + " parts in the same folder.");

        byte[] encKey, macKey;
        DeriveKeys(password, first.Salt, out encKey, out macKey);
        CheckHeaderMac(found[first.Index], first, macKey);

        string name;
        using (var a = NewAes(encKey, first.NameIv))
        using (var d = a.CreateDecryptor())
            name = Path.GetFileName(Encoding.UTF8.GetString(d.TransformFinalBlock(first.EncName, 0, first.EncName.Length)));

        Directory.CreateDirectory(outDir);
        string target = Path.Combine(outDir, name);
        if (File.Exists(target) && !overwrite) throw new TargetExistsException(target);
        string temp = Path.Combine(outDir, Guid.NewGuid().ToString("N") + ".tmp");
        byte[] buffer = new byte[Buf];
        long done = 0;
        bool ok = false;
        try
        {
            using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write))
            {
                for (int i = 1; i <= first.Count; i++)
                {
                    string path = found[i];
                    Header h = ReadHeader(path);
                    CheckHeaderMac(path, h, macKey);
                    long cipherLen = CipherLength(h.DataLength);
                    using (var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                    using (var mac = new HMACSHA256(macKey))
                    using (var a = NewAes(encKey, h.Iv))
                    using (var d = a.CreateDecryptor())
                    {
                        if (input.Length != HeaderSize + MacSize + cipherLen + MacSize) throw Damaged(path);
                        mac.TransformBlock(h.Raw, 0, h.Raw.Length, null, 0);
                        input.Position = HeaderSize + MacSize;
                        var cs = new CryptoStream(output, d, CryptoStreamMode.Write);
                        long left = cipherLen;
                        while (left > 0)
                        {
                            if (cancel()) throw new OperationCanceledException();
                            int n = input.Read(buffer, 0, (int)Math.Min(left, buffer.Length));
                            if (n == 0) throw Damaged(path);
                            mac.TransformBlock(buffer, 0, n, null, 0);
                            try { cs.Write(buffer, 0, n); } catch (CryptographicException) { throw Damaged(path); }
                            left -= n;
                            done = Math.Min(first.TotalLength, done + n);
                            progress((int)(first.TotalLength == 0 ? 100 : done * 100.0 / first.TotalLength));
                        }
                        mac.TransformFinalBlock(new byte[0], 0, 0);
                        byte[] stored = new byte[MacSize];
                        ReadFull(input, stored);
                        if (!Same(stored, mac.Hash)) throw Damaged(path);
                        try { cs.FlushFinalBlock(); } catch (CryptographicException) { throw Damaged(path); }
                    }
                }
                if (output.Length != first.TotalLength) throw new Exception("Joined size does not match the original.");
            }
            if (File.Exists(target)) File.Delete(target);
            File.Move(temp, target);
            ok = true;
            progress(100);
            return target;
        }
        finally
        {
            if (!ok) try { File.Delete(temp); } catch { }
        }
    }

    // Identifies which set a part belongs to; null if it is not a part file.
    public static string SetKey(string path)
    {
        try { Header h = ReadHeader(path); return h == null ? null : Convert.ToBase64String(h.SetId); }
        catch (IOException) { return null; }
    }

    static Exception Damaged(string path) { return new Exception("This part is damaged or was changed:\n" + path); }

    static byte[] Pack(Header h)
    {
        var ms = new MemoryStream(new byte[HeaderSize]);
        var w = new BinaryWriter(ms);
        w.Write(Magic); w.Write(h.SetId); w.Write(h.Salt); w.Write(h.Iv); w.Write(h.NameIv);
        w.Write(h.Index); w.Write(h.Count); w.Write(h.DataLength); w.Write(h.TotalLength);
        w.Write(h.HasPassword);
        w.Write(h.EncName.Length); w.Write(h.EncName);
        return ms.ToArray();
    }

    static Header ReadHeader(string path)
    {
        byte[] raw = new byte[HeaderSize];
        using (var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            if (f.Length < HeaderSize + MacSize) return null;
            ReadFull(f, raw);
        }
        for (int i = 0; i < Magic.Length; i++) if (raw[i] != Magic[i]) return null;
        var r = new BinaryReader(new MemoryStream(raw));
        r.ReadBytes(Magic.Length);
        var h = new Header { Raw = raw, SetId = r.ReadBytes(16), Salt = r.ReadBytes(16), Iv = r.ReadBytes(16),
            NameIv = r.ReadBytes(16), Index = r.ReadInt32(), Count = r.ReadInt32(),
            DataLength = r.ReadInt64(), TotalLength = r.ReadInt64(), HasPassword = r.ReadBoolean() };
        int n = r.ReadInt32();
        if (n < 16 || n > 400 || h.Count < 1 || h.Count > MaxParts || h.Index < 1 || h.Index > h.Count || h.DataLength < 0)
            return null;
        h.EncName = r.ReadBytes(n);
        return h;
    }

    static void CheckHeaderMac(string path, Header h, byte[] macKey)
    {
        byte[] stored = new byte[MacSize];
        using (var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            f.Position = HeaderSize;
            ReadFull(f, stored);
        }
        using (var mac = new HMACSHA256(macKey))
            if (!Same(stored, mac.ComputeHash(h.Raw)))
                throw new Exception(h.HasPassword ? "Wrong password (or the part header is damaged)." : "Part header is damaged:\n" + path);
    }

    static void ReadFull(Stream s, byte[] b)
    {
        int off = 0;
        while (off < b.Length)
        {
            int n = s.Read(b, off, b.Length - off);
            if (n == 0) throw new EndOfStreamException("Part file is cut short.");
            off += n;
        }
    }

    static bool Same(byte[] a, byte[] b)
    {
        if (a.Length != b.Length) return false;
        int d = 0;
        for (int i = 0; i < a.Length; i++) d |= a[i] ^ b[i];
        return d == 0;
    }

    // Writes to the file and feeds the same bytes to the HMAC.
    class MacStream : Stream
    {
        readonly Stream s; readonly HMAC mac;
        public MacStream(Stream s, HMAC mac) { this.s = s; this.mac = mac; }
        public override void Write(byte[] b, int o, int c) { mac.TransformBlock(b, o, c, null, 0); s.Write(b, o, c); }
        public override bool CanRead { get { return false; } }
        public override bool CanSeek { get { return false; } }
        public override bool CanWrite { get { return true; } }
        public override long Length { get { throw new NotSupportedException(); } }
        public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
        public override void Flush() { s.Flush(); }
        public override int Read(byte[] b, int o, int c) { throw new NotSupportedException(); }
        public override long Seek(long o, SeekOrigin r) { throw new NotSupportedException(); }
        public override void SetLength(long v) { throw new NotSupportedException(); }
    }
}

class TargetExistsException : Exception
{
    public TargetExistsException(string path) : base(path) { }
}

class Item
{
    public string Path, Name;   // Name is the relative name, using '/'. A trailing '/' means an empty folder.
    public override string ToString() { return Name; }
}

static class Batch
{
    const string BundleEnd = ".bundle.zip";

    public static List<Item> FromFolder(string folder)
    {
        var list = new List<Item>();
        var root = new DirectoryInfo(folder);
        Walk(root, root.Parent == null ? "" : root.Name + "/", list);
        return list;
    }

    static void Walk(DirectoryInfo d, string prefix, List<Item> list)
    {
        var files = d.GetFiles();
        var dirs = d.GetDirectories();
        foreach (var f in files) list.Add(new Item { Path = f.FullName, Name = prefix + f.Name });
        foreach (var sub in dirs)
            if ((sub.Attributes & FileAttributes.ReparsePoint) == 0)   // skip links, they can loop
            {
                try { Walk(sub, prefix + sub.Name + "/", list); }
                catch (UnauthorizedAccessException) { if ((sub.Attributes & FileAttributes.System) == 0) throw; }
            }
        if (files.Length == 0 && dirs.Length == 0 && prefix != "") list.Add(new Item { Path = d.FullName, Name = prefix });
    }

    // Adds "(2)", "(3)"... so two sources with the same name never collide.
    public static string Unique(string name, ICollection<string> used)
    {
        if (!used.Contains(name.ToLowerInvariant())) return name;
        int slash = name.LastIndexOf('/');
        string dir = name.Substring(0, slash + 1), file = name.Substring(slash + 1);
        for (int i = 2; ; i++)
        {
            string n = dir + Path.GetFileNameWithoutExtension(file) + " (" + i + ")" + Path.GetExtension(file);
            if (!used.Contains(n.ToLowerInvariant())) return n;
        }
    }

    public static void Zip(List<Item> items, string zipPath, Action<int> progress, Func<bool> cancel)
    {
        if (File.Exists(zipPath)) throw new Exception("This zip already exists:\n" + zipPath);
        long total = 0, done = 0;
        foreach (var it in items) if (!it.Name.EndsWith("/")) total += new FileInfo(it.Path).Length;
        var used = new HashSet<string>();
        byte[] buffer = new byte[1 << 20];
        bool ok = false;
        var output = new FileStream(zipPath, FileMode.CreateNew);
        try
        {
            using (var zip = new ZipArchive(output, ZipArchiveMode.Create, false, Encoding.UTF8))
                foreach (var it in items)
                {
                    if (cancel()) throw new OperationCanceledException();
                    if (it.Name.EndsWith("/")) { zip.CreateEntry(it.Name); continue; }
                    string name = Unique(it.Name, used);
                    used.Add(name.ToLowerInvariant());
                    var entry = zip.CreateEntry(name, CompressionLevel.Optimal);
                    DateTime t = File.GetLastWriteTime(it.Path);
                    if (t.Year >= 1980 && t.Year <= 2107) entry.LastWriteTime = t;
                    using (var input = File.OpenRead(it.Path))
                    using (var es = entry.Open())
                    {
                        int n;
                        while ((n = input.Read(buffer, 0, buffer.Length)) > 0)
                        {
                            if (cancel()) throw new OperationCanceledException();
                            es.Write(buffer, 0, n);
                            done += n;
                            progress((int)Math.Min(100, total == 0 ? 100 : done * 100.0 / total));
                        }
                    }
                }
            ok = true;
        }
        finally
        {
            output.Dispose();
            if (!ok) try { File.Delete(zipPath); } catch { }
        }
    }

    // Extracts into a new folder, so nothing existing is ever overwritten.
    public static string Unzip(string zipPath, string outDir, string folderName, Action<int> progress, Func<bool> cancel)
    {
        string dest = Path.Combine(outDir, folderName);
        for (int i = 2; Directory.Exists(dest) || File.Exists(dest); i++) dest = Path.Combine(outDir, folderName + " (" + i + ")");
        dest = Path.GetFullPath(dest);
        byte[] buffer = new byte[1 << 20];
        using (var zip = ZipFile.OpenRead(zipPath))
        {
            long total = 0, done = 0;
            foreach (var e in zip.Entries) total += e.Length;
            Directory.CreateDirectory(dest);
            foreach (var e in zip.Entries)
            {
                if (cancel()) throw new OperationCanceledException();
                string target = Path.GetFullPath(Path.Combine(dest, e.FullName));
                if (!target.StartsWith(dest + Path.DirectorySeparatorChar, StringComparison.Ordinal))
                    throw new Exception("Unsafe path inside zip: " + e.FullName);
                if (e.FullName.EndsWith("/") || e.FullName.EndsWith("\\")) { Directory.CreateDirectory(target); continue; }
                Directory.CreateDirectory(Path.GetDirectoryName(target));
                using (var input = e.Open())
                using (var output = new FileStream(target, FileMode.CreateNew))
                {
                    int n;
                    while ((n = input.Read(buffer, 0, buffer.Length)) > 0)
                    {
                        if (cancel()) throw new OperationCanceledException();
                        output.Write(buffer, 0, n);
                        done += n;
                        progress((int)Math.Min(100, total == 0 ? 100 : done * 100.0 / total));
                    }
                }
            }
        }
        return dest;
    }

    public static string Split(List<Item> items, string outDir, bool zipFirst, int parts, long partSize, string pw,
                               Action<int> progress, Func<bool> cancel)
    {
        if (zipFirst)
        {
            Directory.CreateDirectory(outDir);
            string temp = Path.Combine(outDir, "Archive_" + DateTime.Now.ToString("yyyyMMdd_HHmmss") + BundleEnd);
            Zip(items, temp, p => progress(p / 2), cancel);
            try
            {
                long len = new FileInfo(temp).Length;
                Core.Split(temp, outDir, (int)Math.Min(parts, len), partSize, pw, p => progress(50 + p / 2), cancel);
            }
            finally { try { File.Delete(temp); } catch { } }
            return "Done. Zipped and split into " + outDir;
        }

        var files = items.FindAll(x => !x.Name.EndsWith("/"));
        if (files.Count == 0) throw new Exception("There are no files to split.");
        var errors = new List<string>();
        var used = new HashSet<string>();
        for (int i = 0; i < files.Count; i++)
        {
            int index = i;
            Item it = files[i];
            try
            {
                string dir = outDir;
                if (files.Count > 1)
                {
                    string name = Unique(it.Name, used);
                    used.Add(name.ToLowerInvariant());
                    dir = Path.Combine(outDir, name.Replace('/', Path.DirectorySeparatorChar) + ".parts");
                }
                long len = new FileInfo(it.Path).Length;
                int n = files.Count > 1 ? (int)Math.Max(1, Math.Min(parts, len)) : parts;   // tiny files get fewer parts
                Core.Split(it.Path, dir, n, partSize, pw, p => progress((index * 100 + p) / files.Count), cancel);
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex) { errors.Add(it.Name + ": " + ex.Message); }
        }
        return Summary("Split", files.Count, errors, outDir);
    }

    // Joins one set. Returns the restored file, or the folder if a bundle was unzipped.
    public static string JoinOne(string part, string outDir, string pw, bool overwrite, bool unzip,
                                 Action<int> progress, Func<bool> cancel)
    {
        string file = Core.Join(part, outDir, pw, overwrite, progress, cancel);
        if (!unzip || !file.EndsWith(BundleEnd, StringComparison.OrdinalIgnoreCase)) return file;
        string name = Path.GetFileName(file);
        string folder = Unzip(file, outDir, name.Substring(0, name.Length - BundleEnd.Length), progress, cancel);
        File.Delete(file);
        return folder;
    }

    public static string JoinAll(string root, string outDir, string pw, bool unzip, Action<int> progress, Func<bool> cancel)
    {
        root = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar);
        var sets = new List<string>();
        var seen = new HashSet<string>();
        foreach (var it in FromFolder(root))
        {
            if (!it.Path.EndsWith(".fsp", StringComparison.OrdinalIgnoreCase)) continue;
            string id = Core.SetKey(it.Path);
            if (id != null && seen.Add(Path.GetDirectoryName(it.Path) + "|" + id)) sets.Add(it.Path);
        }
        if (sets.Count == 0) throw new Exception("No part files were found in that folder.");
        var errors = new List<string>();
        for (int i = 0; i < sets.Count; i++)
        {
            int index = i;
            try
            {
                // Recreate the original folder layout: drop the "name.parts" level.
                string dir = Path.GetDirectoryName(sets[i]);
                if (dir.Length > root.Length && dir.EndsWith(".parts", StringComparison.OrdinalIgnoreCase)) dir = Path.GetDirectoryName(dir);
                string rel = dir.Length > root.Length ? dir.Substring(root.Length + 1) : "";
                JoinOne(sets[i], Path.Combine(outDir, rel), pw, false, unzip, p => progress((index * 100 + p) / sets.Count), cancel);
            }
            catch (OperationCanceledException) { throw; }
            catch (TargetExistsException ex) { errors.Add("Skipped, already exists: " + ex.Message); }
            catch (Exception ex) { errors.Add(sets[i] + ": " + ex.Message); }
        }
        return Summary("Joined", sets.Count, errors, outDir);
    }

    static string Summary(string verb, int count, List<string> errors, string outDir)
    {
        string s = verb + " " + (count - errors.Count) + " of " + count + ". Saved in " + outDir;
        if (errors.Count > 0) s += "\nFailed:\n" + string.Join("\n", errors.ToArray());
        return s;
    }
}

class MainForm : Form
{
    ListBox list = new ListBox();
    TextBox splitOut = Box(), splitPw = Box(), splitPw2 = Box(), joinFile = Box(), joinFolder = Box(), joinOut = Box(), joinPw = Box(), zipFile = Box(), zipOut = Box();
    CheckBox zipFirst = new CheckBox(), unzip = new CheckBox();
    RadioButton byCount = new RadioButton(), bySize = new RadioButton();
    NumericUpDown count = new NumericUpDown(), size = new NumericUpDown();
    ComboBox unit = new ComboBox();
    TabControl tabs = new TabControl();
    Button cancelBtn = new Button();
    ProgressBar bar = new ProgressBar();
    Label status = new Label();
    BackgroundWorker worker = new BackgroundWorker();

    static TextBox Box() { return new TextBox { Width = 340 }; }

    static Button Btn(Control p, string text, int x, int y, int w, Action click)
    {
        var b = new Button { Text = text };
        b.SetBounds(x, y, w, 28);
        b.Click += delegate { click(); };
        p.Controls.Add(b);
        return b;
    }

    static void Note(Control p, string text, int x, int y)
    {
        p.Controls.Add(new Label { Text = text, AutoSize = true, Location = new Point(x, y), ForeColor = Color.DimGray });
    }

    public MainForm()
    {
        Text = "File Splitter & Joiner";
        try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }
        Font = new Font("Segoe UI", 9f);
        AutoScaleDimensions = new SizeF(96f, 96f);
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(580, 540);
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;

        tabs.SetBounds(10, 10, 560, 440);
        var s = new TabPage("Split"); var j = new TabPage("Join"); var z = new TabPage("Unzip");
        tabs.TabPages.AddRange(new[] { s, j, z });

        list.SetBounds(15, 15, 420, 110);
        list.SelectionMode = SelectionMode.MultiExtended;
        list.HorizontalScrollbar = true;
        s.Controls.Add(list);
        Btn(s, "Add files...", 445, 14, 100, AddFiles);
        Btn(s, "Add folder...", 445, 45, 100, AddFolder);
        Btn(s, "Remove", 445, 76, 100, () => { for (int i = list.SelectedIndices.Count - 1; i >= 0; i--) list.Items.RemoveAt(list.SelectedIndices[i]); });
        Btn(s, "Clear", 445, 107, 100, () => list.Items.Clear());

        FileRow(s, 148, "Save to", splitOut, () => PickFolder(splitOut));
        zipFirst.Text = "Zip everything into one archive before splitting"; zipFirst.SetBounds(140, 178, 380, 24);
        byCount.Text = "Number of parts"; byCount.Checked = true; byCount.SetBounds(15, 210, 120, 24);
        count.Minimum = 1; count.Maximum = Core.MaxParts; count.Value = 4; count.SetBounds(140, 211, 80, 24);
        bySize.Text = "Size of each part"; bySize.SetBounds(15, 240, 120, 24);
        size.Minimum = 1; size.Maximum = 1000000; size.Value = 700; size.SetBounds(140, 241, 80, 24);
        unit.DropDownStyle = ComboBoxStyle.DropDownList; unit.Items.AddRange(new object[] { "KB", "MB", "GB" });
        unit.SelectedIndex = 1; unit.SetBounds(228, 240, 60, 24);
        s.Controls.AddRange(new Control[] { zipFirst, byCount, count, bySize, size, unit });
        PwRow(s, 280, "Password", splitPw);
        PwRow(s, 310, "Repeat password", splitPw2);
        Note(s, "Without a password, anyone who has this app can join the parts.", 137, 338);
        Btn(s, "Split", 140, 365, 110, StartSplit);
        Btn(s, "Zip only", 260, 365, 110, StartZip);
        Note(s, "(no password)", 380, 371);

        FileRow(j, 20, "Any one part", joinFile, () => PickFile(joinFile, "Part files|*.fsp|All files|*.*"));
        FileRow(j, 55, "Or a whole folder", joinFolder, () => PickFolder(joinFolder));
        FileRow(j, 90, "Save to", joinOut, () => PickFolder(joinOut));
        PwRow(j, 125, "Password", joinPw);
        unzip.Text = "Unzip archives that this app zipped"; unzip.Checked = true; unzip.SetBounds(140, 155, 340, 24);
        j.Controls.Add(unzip);
        Btn(j, "Join", 140, 190, 110, () => StartJoin(false));
        Btn(j, "Join all in folder", 260, 190, 140, StartJoinAll);
        Note(j, "Keep the parts of each file together in one folder.", 137, 228);

        FileRow(z, 20, "Zip file", zipFile, () => PickFile(zipFile, "Zip files|*.zip"));
        FileRow(z, 55, "Extract to", zipOut, () => PickFolder(zipOut));
        Btn(z, "Unzip", 140, 90, 110, StartUnzip);

        bar.SetBounds(10, 460, 470, 24);
        cancelBtn.Text = "Cancel"; cancelBtn.SetBounds(490, 459, 80, 26); cancelBtn.Enabled = false;
        cancelBtn.Click += delegate { worker.CancelAsync(); };
        status.SetBounds(10, 492, 560, 40); status.Text = "Ready. You can also drag files and folders onto this window.";
        Controls.AddRange(new Control[] { tabs, bar, cancelBtn, status });

        AllowDrop = true;
        DragEnter += (o, e) => { if (e.Data.GetDataPresent(DataFormats.FileDrop)) e.Effect = DragDropEffects.Copy; };
        DragDrop += (o, e) =>
        {
            if (worker.IsBusy) return;
            var paths = (string[])e.Data.GetData(DataFormats.FileDrop);
            if (tabs.SelectedIndex == 2 && File.Exists(paths[0])) SetFile(zipFile, paths[0]);
            else if (paths[0].EndsWith(".fsp", StringComparison.OrdinalIgnoreCase)) { tabs.SelectedIndex = 1; SetFile(joinFile, paths[0]); }
            else if (tabs.SelectedIndex == 1 && Directory.Exists(paths[0])) SetFile(joinFolder, paths[0]);
            else { tabs.SelectedIndex = 0; foreach (var p in paths) Add(p); }
        };

        worker.WorkerReportsProgress = true;
        worker.WorkerSupportsCancellation = true;
        worker.ProgressChanged += (o, e) => { bar.Value = Math.Max(0, Math.Min(100, e.ProgressPercentage)); status.Text = "Working... " + bar.Value + "%"; };
        FormClosing += (o, e) =>
        {
            if (!worker.IsBusy) return;
            worker.CancelAsync(); e.Cancel = true;
            status.Text = "Cancelling. Close the window again in a moment.";
        };
    }

    void FileRow(Control p, int y, string label, TextBox box, Action browse)
    {
        p.Controls.Add(new Label { Text = label, Location = new Point(15, y + 3), AutoSize = true });
        box.Location = new Point(140, y);
        p.Controls.Add(box);
        Btn(p, "Browse...", 488, y - 2, 60, browse);
    }

    void PwRow(Control p, int y, string label, TextBox box)
    {
        p.Controls.Add(new Label { Text = label, Location = new Point(15, y + 3), AutoSize = true });
        box.Location = new Point(140, y); box.UseSystemPasswordChar = true;
        p.Controls.Add(box);
    }

    void Add(string path)
    {
        try
        {
            var found = new List<Item>();
            if (Directory.Exists(path)) found = Batch.FromFolder(path);
            else if (File.Exists(path)) found.Add(new Item { Path = path, Name = Path.GetFileName(path) });
            list.BeginUpdate();
            foreach (var it in found) list.Items.Add(it);
            list.EndUpdate();
            string full = Path.GetFullPath(path).TrimEnd(Path.DirectorySeparatorChar);
            string parent = Path.GetDirectoryName(full);
            if (splitOut.Text == "" && parent != null) splitOut.Text = Path.Combine(parent, Path.GetFileName(full) + "_split");
        }
        catch (Exception ex) { Warn(ex.Message); }
    }

    void AddFiles()
    {
        using (var d = new OpenFileDialog { Multiselect = true })
            if (d.ShowDialog(this) == DialogResult.OK) foreach (var f in d.FileNames) Add(f);
    }

    void AddFolder()
    {
        using (var d = new FolderBrowserDialog())
            if (d.ShowDialog(this) == DialogResult.OK) Add(d.SelectedPath);
    }

    void SetFile(TextBox box, string path)
    {
        box.Text = path;
        string dir = Path.GetDirectoryName(path) ?? path;
        if (box == zipFile) zipOut.Text = dir;
        else joinOut.Text = Path.Combine(dir, "joined");
    }

    void PickFile(TextBox box, string filter)
    {
        using (var d = new OpenFileDialog { Filter = filter })
            if (d.ShowDialog(this) == DialogResult.OK) SetFile(box, d.FileName);
    }

    void PickFolder(TextBox box)
    {
        using (var d = new FolderBrowserDialog())
            if (d.ShowDialog(this) == DialogResult.OK)
            {
                box.Text = d.SelectedPath;
                if (box == joinFolder) joinOut.Text = d.SelectedPath.TrimEnd('\\', '/') + "_joined";
            }
    }

    List<Item> Items()
    {
        var l = new List<Item>();
        foreach (Item it in list.Items) l.Add(it);
        return l;
    }

    void StartSplit()
    {
        if (list.Items.Count == 0 || splitOut.Text.Trim() == "") { Warn("Add files or a folder, and choose where to save."); return; }
        if (splitPw.Text != splitPw2.Text) { Warn("The two passwords do not match."); return; }
        var items = Items();
        string dir = splitOut.Text, pw = splitPw.Text;
        bool zip = zipFirst.Checked;
        int parts = (int)count.Value;
        long partSize = bySize.Checked ? (long)size.Value << (10 * (unit.SelectedIndex + 1)) : 0;
        Run((progress, cancel) => Batch.Split(items, dir, zip, parts, partSize, pw, progress, cancel));
    }

    void StartZip()
    {
        if (list.Items.Count == 0) { Warn("Add files or a folder first."); return; }
        string path;
        using (var d = new SaveFileDialog { Filter = "Zip files|*.zip", FileName = "Archive.zip", OverwritePrompt = false })
        {
            if (d.ShowDialog(this) != DialogResult.OK) return;
            path = d.FileName;
        }
        var items = Items();
        Run((progress, cancel) => { Batch.Zip(items, path, progress, cancel); return "Done. Zip saved:\n" + path; });
    }

    void StartUnzip()
    {
        if (!File.Exists(zipFile.Text) || zipOut.Text.Trim() == "") { Warn("Choose a zip file and a folder first."); return; }
        string zip = zipFile.Text, dir = zipOut.Text;
        Run((progress, cancel) => "Done. Extracted to:\n" + Batch.Unzip(zip, dir, Path.GetFileNameWithoutExtension(zip), progress, cancel));
    }

    void StartJoin(bool overwrite)
    {
        if (!File.Exists(joinFile.Text) || joinOut.Text.Trim() == "") { Warn("Choose a part file and where to save."); return; }
        string part = joinFile.Text, dir = joinOut.Text, pw = joinPw.Text;
        bool un = unzip.Checked;
        Run((progress, cancel) => "Done. Restored:\n" + Batch.JoinOne(part, dir, pw, overwrite, un, progress, cancel));
    }

    void StartJoinAll()
    {
        if (!Directory.Exists(joinFolder.Text) || joinOut.Text.Trim() == "") { Warn("Choose the folder with parts and where to save."); return; }
        string root = joinFolder.Text, dir = joinOut.Text, pw = joinPw.Text;
        bool un = unzip.Checked;
        Run((progress, cancel) => Batch.JoinAll(root, dir, pw, un, progress, cancel));
    }

    void Run(Func<Action<int>, Func<bool>, string> job)
    {
        SetBusy(true);
        DoWorkEventHandler work = null;
        RunWorkerCompletedEventHandler finished = null;
        work = (o, e) =>
        {
            int last = -1;
            e.Result = job(p => { if (p != last) { last = p; worker.ReportProgress(p); } }, () => worker.CancellationPending);
        };
        finished = (o, e) =>
        {
            worker.DoWork -= work; worker.RunWorkerCompleted -= finished;
            SetBusy(false);
            if (e.Error is OperationCanceledException) { bar.Value = 0; status.Text = "Cancelled."; }
            else if (e.Error is TargetExistsException)
            {
                status.Text = "File already exists.";
                if (MessageBox.Show(this, "Replace this file?\n" + e.Error.Message, Text, MessageBoxButtons.YesNo) == DialogResult.Yes) StartJoin(true);
            }
            else if (e.Error != null) { bar.Value = 0; status.Text = "Failed."; Warn(e.Error.Message); }
            else
            {
                string result = (string)e.Result;
                status.Text = result.Split(new[] { "\nFailed:" }, StringSplitOptions.None)[0];
                if (result.Contains("\nFailed:")) Warn(result.Length > 1500 ? result.Substring(0, 1500) + "..." : result);
            }
        };
        worker.DoWork += work; worker.RunWorkerCompleted += finished;
        worker.RunWorkerAsync();
    }

    void SetBusy(bool busy)
    {
        tabs.Enabled = !busy; cancelBtn.Enabled = busy;
        if (busy) { bar.Value = 0; status.Text = "Preparing..."; }
    }

    void Warn(string m) { MessageBox.Show(this, m, Text, MessageBoxButtons.OK, MessageBoxIcon.Warning); }
}

static class Program
{
    // Optional command line:  split <file> <folder> <parts> [password]  |  join <part> <folder> [password]
    [STAThread]
    static int Main(string[] args)
    {
        if (args.Length > 0)
        {
            try
            {
                if (args[0] == "split" && args.Length >= 4)
                    Core.Split(args[1], args[2], int.Parse(args[3]), 0, args.Length > 4 ? args[4] : "", p => { }, () => false);
                else if (args[0] == "join" && args.Length >= 3)
                    Core.Join(args[1], args[2], args.Length > 3 ? args[3] : "", false, p => { }, () => false);
                else return 2;
                return 0;
            }
            catch (Exception ex) { Console.Error.WriteLine(ex.Message); return 1; }
        }
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.Run(new MainForm());
        return 0;
    }
}
