using System.Buffers.Text;
using System.Collections.ObjectModel;
using System.Security.Cryptography;
using Avalonia.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using FindHash.App.Services;
using FindHash.Core.Encryption;
using FindHash.Core.Hashing;
using FindHash.Core.Insights;

namespace FindHash.App.ViewModels;

/// <summary>An algorithm as offered in a picker.</summary>
public sealed record AlgorithmOption(HashAlgorithmDescriptor Descriptor)
{
    public string Name => Descriptor.Name;

    public override string ToString() => Name;
}

public sealed record FormatOption(DigestFormat Format, string Name)
{
    public override string ToString() => Name;
}

/// <summary>
/// The original FindHash screen, rebuilt: live digests of personal details with any algorithm,
/// optional HMAC keying, and an explanation of how easily each value could be recovered.
/// </summary>
public sealed partial class HashTextViewModel : PageViewModel
{
    private readonly IAppServices _services;
    private readonly MainWindowViewModel _main;
    private readonly List<FieldViewModel> _builtInOrder;

    public HashTextViewModel(IAppServices services, MainWindowViewModel main)
    {
        _services = services;
        _main = main;
        Algorithms = [.. HashAlgorithms.Supported.Select(a => new AlgorithmOption(a))];
        Formats =
        [
            new(DigestFormat.Hex, "hex"),
            new(DigestFormat.HexUpper, "HEX"),
            new(DigestFormat.Base64, "Base64"),
        ];
        SelectedAlgorithm = Algorithms[0];
        SelectedFormat = Formats[0];
        Fields =
        [
            new FieldViewModel(this, services, "Name", "e.g. Ada Lovelace", Icons.Account, removable: false),
            new FieldViewModel(this, services, "Email", "e.g. ada@example.com", Icons.Email, removable: false),
            new FieldViewModel(this, services, "Number", "e.g. 0821234567", Icons.Phone, removable: false),
        ];
        _builtInOrder = [.. Fields];
    }

    public override string Title => "Hash";

    public override string Subtitle => "Fingerprint personal details, and see why a plain hash does not hide them.";

    public override Geometry Icon => Icons.Hash;

    public ObservableCollection<FieldViewModel> Fields { get; }

    public IReadOnlyList<AlgorithmOption> Algorithms { get; }

    public IReadOnlyList<FormatOption> Formats { get; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanUseHmac), nameof(IsKeyed), nameof(KeyHint))]
    public partial AlgorithmOption SelectedAlgorithm { get; set; }

    [ObservableProperty]
    public partial FormatOption SelectedFormat { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsKeyed), nameof(KeyHint))]
    public partial bool UseHmac { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsKeyed), nameof(KeyHint))]
    public partial string HmacKey { get; set; } = string.Empty;

    [ObservableProperty]
    public partial bool RevealKey { get; set; }

    public bool CanUseHmac => SelectedAlgorithm.Descriptor.SupportsHmac;

    /// <summary>True when digests are actually being keyed (HMAC on, key present, algorithm allows it).</summary>
    public bool IsKeyed => UseHmac && CanUseHmac && HmacKey.Length > 0;

    public string KeyHint => !CanUseHmac
        ? $"{SelectedAlgorithm.Name} is a checksum: it has no keyed form."
        : UseHmac && HmacKey.Length == 0
            ? "Enter a secret key, or generate one."
            : IsKeyed
                ? $"HMAC-{SelectedAlgorithm.Name}: nobody can test guesses without this key."
                : "Off: anyone can hash candidate values and compare.";

    /// <summary>The non-empty fields, as a record for the Encrypt page.</summary>
    public IReadOnlyList<RecordField> CurrentRecord() =>
        [.. Fields.Where(f => !string.IsNullOrEmpty(f.Value)).Select(f => new RecordField(f.Label, f.Value))];

    /// <summary>Replaces the fields with a decrypted record.</summary>
    public void LoadRecord(IEnumerable<RecordField> record)
    {
        // Reuse the built-in rows (and their icons) when labels match; anything else becomes a custom row.
        var reusable = Fields.Where(f => !f.IsRemovable).ToList();
        Fields.Clear();
        foreach (var field in record)
        {
            var row = reusable.FirstOrDefault(r => r.Label == field.Label);
            if (row is not null)
            {
                reusable.Remove(row);
            }
            else
            {
                row = new FieldViewModel(this, _services, field.Label, string.Empty, Icons.Tag, removable: true);
            }

            Fields.Add(row);
            row.Value = field.Value;
        }

        // Records only carry the fields that were filled in. Keep the built-in rows the record
        // left out, empty, in their usual order: they cannot be removed or added back by hand.
        foreach (var row in reusable)
        {
            row.Value = string.Empty;
            Fields.Insert(Math.Min(_builtInOrder.IndexOf(row), Fields.Count), row);
        }
    }

    internal void Recompute(FieldViewModel field)
    {
        if (string.IsNullOrEmpty(field.Value))
        {
            field.Digest = string.Empty;
            field.Insight = null;
            return;
        }

        var algorithm = SelectedAlgorithm.Descriptor.Id;
        var digest = Hasher.Compute(algorithm, field.Value, IsKeyed ? HmacKey : null);
        field.Digest = DigestText.Format(digest, SelectedFormat.Format);
        var insight = InputInsights.Analyze(field.Value, algorithm, IsKeyed);
        field.Insight = insight.Exposure == Exposure.None ? null : insight;
    }

    [RelayCommand]
    private void AddField()
    {
        var field = new FieldViewModel(this, _services, $"Field {Fields.Count + 1}", "Any value", Icons.Tag, removable: true);
        Fields.Add(field);
    }

    [RelayCommand]
    private void GenerateKey()
    {
        UseHmac = true;
        HmacKey = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        RevealKey = true;
    }

    [RelayCommand]
    private void EncryptDetails()
    {
        _main.Encrypt.EncryptDetails = true;
        _main.Navigate(_main.Encrypt);
    }

    internal void Remove(FieldViewModel field) => Fields.Remove(field);

    partial void OnSelectedAlgorithmChanged(AlgorithmOption value) => RecomputeAll();

    partial void OnSelectedFormatChanged(FormatOption value) => RecomputeAll();

    partial void OnUseHmacChanged(bool value) => RecomputeAll();

    partial void OnHmacKeyChanged(string value) => RecomputeAll();

    private void RecomputeAll()
    {
        // Property initializers run before Fields exists.
        if (Fields is null)
        {
            return;
        }

        foreach (var field in Fields)
        {
            Recompute(field);
        }
    }
}

public sealed partial class FieldViewModel : ViewModelBase
{
    private readonly HashTextViewModel _owner;

    public FieldViewModel(HashTextViewModel owner, IAppServices services, string label, string placeholder, Geometry icon, bool removable)
    {
        _owner = owner;
        Label = label;
        Placeholder = placeholder;
        Icon = icon;
        IsRemovable = removable;
        Copy = new CopyFeedback(services);
    }

    public string Label { get; }

    public string Placeholder { get; }

    public Geometry Icon { get; }

    public bool IsRemovable { get; }

    public CopyFeedback Copy { get; }

    [ObservableProperty]
    public partial string Value { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasDigest))]
    public partial string Digest { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasInsight), nameof(InsightTitle), nameof(InsightDetail), nameof(IsHighExposure), nameof(IsMediumExposure), nameof(IsLowExposure), nameof(InsightIcon))]
    public partial InputInsight? Insight { get; set; }

    public bool HasDigest => Digest.Length > 0;

    public bool HasInsight => Insight is not null;

    public string InsightTitle => Insight?.Title ?? string.Empty;

    public string InsightDetail => Insight?.Detail ?? string.Empty;

    public bool IsHighExposure => Insight?.Exposure == Exposure.High;

    public bool IsMediumExposure => Insight?.Exposure == Exposure.Medium;

    public bool IsLowExposure => Insight?.Exposure == Exposure.Low;

    public Geometry InsightIcon => Insight?.Exposure == Exposure.Low ? Icons.ShieldCheck : Icons.Alert;

    [RelayCommand]
    private Task CopyDigest() => Copy.CopyAsync(Digest);

    [RelayCommand]
    private void Remove() => _owner.Remove(this);

    partial void OnValueChanged(string value) => _owner.Recompute(this);
}
