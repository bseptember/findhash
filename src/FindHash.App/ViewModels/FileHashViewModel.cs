using System.Collections.ObjectModel;
using System.Globalization;
using Avalonia.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using FindHash.App.Services;
using FindHash.Core.Hashing;
using FindHash.Core.Verification;

namespace FindHash.App.ViewModels;

public enum VerificationState
{
    None,
    Match,
    Mismatch,
    Warning,
    Info,
}

/// <summary>
/// Streams files through any set of algorithms in one pass and verifies them against whatever
/// checksum notation the user pastes, computing missing algorithms on demand.
/// </summary>
public sealed partial class FileHashViewModel : PageViewModel
{
    private static readonly HashAlgorithmId[] s_defaults =
        [HashAlgorithmId.Sha256, HashAlgorithmId.Sha512, HashAlgorithmId.Sha1, HashAlgorithmId.Md5];

    /// <summary>How long the checksum must stay unchanged before more algorithms are computed.</summary>
    internal static readonly TimeSpan AutoEnableDelay = TimeSpan.FromMilliseconds(600);

    private readonly IAppServices _services;
    private CancellationTokenSource? _cts;
    private int _run;
    private bool _suppressRehash;
    private string? _autoEnabledFor;

    public FileHashViewModel(IAppServices services)
    {
        _services = services;
        Algorithms = [.. HashAlgorithms.Supported.Select(a => new AlgorithmToggleViewModel(this, a, s_defaults.Contains(a.Id)))];
    }

    public override string Title => "Files";

    public override string Subtitle => "Checksum any file in a single streaming pass, then verify it against what the publisher printed.";

    public override Geometry Icon => Icons.File;

    public ObservableCollection<AlgorithmToggleViewModel> Algorithms { get; }

    public ObservableCollection<DigestRowViewModel> Results { get; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasFile), nameof(FileName), nameof(FileDirectory))]
    public partial string? FilePath { get; set; }

    [ObservableProperty]
    public partial string FileSize { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanCancel))]
    public partial bool IsHashing { get; set; }

    [ObservableProperty]
    public partial double Progress { get; set; }

    [ObservableProperty]
    public partial string ProgressText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial bool IsDragOver { get; set; }

    [ObservableProperty]
    public partial string ExpectedText { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasVerification), nameof(IsMatch), nameof(IsMismatch), nameof(IsWarning), nameof(IsInfo), nameof(VerificationIcon))]
    public partial VerificationState Verification { get; set; }

    [ObservableProperty]
    public partial string VerificationTitle { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string VerificationDetail { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string? ErrorMessage { get; set; }

    public bool HasFile => FilePath is not null;

    public string FileName => FilePath is null ? string.Empty : Path.GetFileName(FilePath);

    public string FileDirectory => FilePath is null ? string.Empty : Path.GetDirectoryName(FilePath) ?? string.Empty;

    public bool CanCancel => IsHashing;

    public bool HasResults => Results.Count > 0;

    public bool HasVerification => Verification != VerificationState.None;

    public bool IsMatch => Verification == VerificationState.Match;

    public bool IsMismatch => Verification == VerificationState.Mismatch;

    public bool IsWarning => Verification == VerificationState.Warning;

    public bool IsInfo => Verification == VerificationState.Info;

    public Geometry VerificationIcon => Verification switch
    {
        VerificationState.Match => Icons.CheckCircle,
        VerificationState.Mismatch => Icons.CloseCircle,
        VerificationState.Info => Icons.Info,
        _ => Icons.AlertCircle,
    };

    /// <summary>Hashes <paramref name="path"/> with every selected algorithm, cancelling any run in progress.</summary>
    public async Task HashFileAsync(string path)
    {
        ErrorMessage = null;
        FileInfo info;
        try
        {
            info = new FileInfo(path);
            if (!info.Exists)
            {
                ErrorMessage = $"{path} does not exist or is a folder.";
                return;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            ErrorMessage = ex.Message;
            return;
        }

        FilePath = info.FullName;
        FileSize = FormatBytes(info.Length);
        _autoEnabledFor = null;
        await RehashAsync();
    }

    [RelayCommand]
    private async Task Browse()
    {
        if (await _services.PickFileAsync() is { } path)
        {
            await HashFileAsync(path);
        }
    }

    [RelayCommand]
    private void Cancel() => _cts?.Cancel();

    [RelayCommand]
    private void ClearExpected() => ExpectedText = string.Empty;

    internal async Task RehashAsync()
    {
        if (FilePath is not { } path || _suppressRehash)
        {
            return;
        }

        var selected = Algorithms.Where(a => a.IsSelected).Select(a => a.Descriptor.Id).ToList();
        _cts?.Cancel();
        var cts = _cts = new CancellationTokenSource();
        var run = ++_run;
        Results.Clear();
        OnPropertyChanged(nameof(HasResults));

        if (selected.Count == 0)
        {
            IsHashing = false;
            Progress = 0;
            ProgressText = "Select at least one algorithm.";
            await VerifyExpectedAsync();
            return;
        }

        IsHashing = true;
        Progress = 0;
        ProgressText = "Starting…";
        var progress = new Progress<HashProgress>(p =>
        {
            if (run != _run)
            {
                return;
            }

            Progress = (p.Fraction ?? 0) * 100;
            ProgressText = p.TotalBytes is { } total
                ? $"{FormatBytes(p.BytesProcessed)} of {FormatBytes(total)} · {FormatBytes(p.BytesPerSecond)}/s"
                : $"{FormatBytes(p.BytesProcessed)} · {FormatBytes(p.BytesPerSecond)}/s";
        });

        var completed = false;
        try
        {
            var result = await Task.Run(() => StreamHasher.HashFileAsync(path, selected, progress, cts.Token), cts.Token);
            if (run != _run)
            {
                return;
            }

            foreach (var digest in result.Digests)
            {
                Results.Add(new DigestRowViewModel(_services, digest));
            }

            OnPropertyChanged(nameof(HasResults));
            Progress = 100;
            ProgressText = $"{FormatBytes(result.Length)} hashed in {FormatSeconds(result.Elapsed)} · {FormatBytes(result.BytesPerSecond)}/s";
            completed = true;
        }
        catch (OperationCanceledException) when (run == _run)
        {
            ProgressText = "Cancelled.";
        }
        catch (OperationCanceledException)
        {
            // Superseded by a newer run.
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            if (run == _run)
            {
                ErrorMessage = ex.Message;
                ProgressText = "Could not read the file.";
            }
        }
        finally
        {
            if (run == _run)
            {
                IsHashing = false;
            }
        }

        if (completed)
        {
            await VerifyExpectedAsync();
        }
        else if (run == _run && Verification == VerificationState.Info)
        {
            // Nothing to verify against: drop the "checking" note.
            SetVerification(VerificationState.None, string.Empty, string.Empty);
        }
    }

    partial void OnExpectedTextChanged(string value) => _ = VerifyExpectedAsync();

    private async Task VerifyExpectedAsync()
    {
        foreach (var row in Results)
        {
            row.IsMatch = false;
        }

        if (!TryGetExpected(out var expected))
        {
            return;
        }

        if (IsHashing)
        {
            SetVerification(VerificationState.Info, "Checking…", "The checksum is verified as soon as hashing finishes.");
            return;
        }

        var outcome = ChecksumVerifier.Verify(expected, Results.Select(r => r.Result));

        // No match among the digests already computed: compute what else the checksum could be
        // (a SHA3-256 line, or a 256-bit digest that is SHA3 rather than SHA-2) before calling it
        // a mismatch. Only once per pasted checksum, so unticking an algorithm stays unticked.
        if (outcome.Status != VerificationStatus.Match && _autoEnabledFor != ExpectedText)
        {
            var missing = MissingAlgorithms(outcome);
            if (missing.Count > 0)
            {
                // Wait for typing to pause: a half-typed digest of 8, 16 or 32 characters looks like a
                // CRC-32, XXH3 or MD5 checksum and must not tick those and re-read the file.
                var text = ExpectedText;
                var run = _run;
                SetVerification(VerificationState.Info, "Checking…",
                    $"Computing {string.Join(" and ", missing.Select(a => a.Name))} to compare.");
                await Task.Delay(AutoEnableDelay);
                missing = MissingAlgorithms(outcome);
                if (text != ExpectedText || run != _run || IsHashing || missing.Count == 0)
                {
                    // A newer edit, file or run has taken over and verifies for itself.
                    return;
                }

                _autoEnabledFor = ExpectedText;
                _suppressRehash = true;
                foreach (var toggle in missing)
                {
                    toggle.IsSelected = true;
                }

                _suppressRehash = false;
                await RehashAsync();
                return;
            }
        }

        Show(outcome);
    }

    private List<AlgorithmToggleViewModel> MissingAlgorithms(VerificationOutcome outcome) =>
        [.. Algorithms.Where(a => outcome.CompatibleAlgorithms.Contains(a.Descriptor) && !a.IsSelected)];

    private void Show(VerificationOutcome outcome)
    {
        var expected = outcome.Expected;
        switch (outcome.Status)
        {
            case VerificationStatus.Match:
                Results.First(r => r.Result == outcome.MatchedDigest).IsMatch = true;
                SetVerification(VerificationState.Match, $"Verified: matches the published {outcome.MatchedDigest!.Algorithm.Name}",
                    $"{FileName} is bit-for-bit the file this checksum describes. Format: {expected.Notation}.");
                break;
            case VerificationStatus.Mismatch:
                var computed = outcome.CompatibleAlgorithms.Where(a => Results.Any(r => r.Result.Algorithm == a)).ToList();
                var uncomputed = outcome.CompatibleAlgorithms.Except(computed).ToList();
                if (uncomputed.Count > 0)
                {
                    SetVerification(VerificationState.Warning, "Not verified yet",
                        $"No computed digest matches, but the checksum could be {string.Join(" or ", uncomputed.Select(a => a.Name))}: select it to finish the check.");
                }
                else
                {
                    SetVerification(VerificationState.Mismatch, "Mismatch: this is not the published file",
                        $"No {string.Join(" or ", computed.Select(a => a.Name))} digest of {FileName} equals the checksum. The download may be corrupt, incomplete or tampered with.");
                }

                break;
            default:
                if (outcome.CompatibleAlgorithms.Count > 0)
                {
                    SetVerification(VerificationState.Warning, "Not computed",
                        $"Select {string.Join(" or ", outcome.CompatibleAlgorithms.Select(a => a.Name))} to check this checksum.");
                }
                else
                {
                    SetVerification(VerificationState.Warning, "Cannot compute this checksum",
                        expected.NamedAlgorithm is { } named
                            ? $"It names {named}, which this system cannot compute."
                            : $"No available algorithm produces a {expected.Bytes.Length * 8}-bit digest.");
                }

                break;
        }
    }

    private bool TryGetExpected(out ExpectedDigest expected)
    {
        expected = null!;
        if (string.IsNullOrWhiteSpace(ExpectedText))
        {
            SetVerification(VerificationState.None, string.Empty, string.Empty);
            return false;
        }

        var entries = ChecksumParser.ParseAll(ExpectedText);
        if (entries.Count == 0)
        {
            SetVerification(VerificationState.Warning, "That does not look like a checksum",
                "Paste a hex or Base64 digest, a sha256sum or BSD line, an SRI hash, or a whole SHA256SUMS file.");
            return false;
        }

        var selected = ChecksumVerifier.SelectFor(entries, FilePath is null ? null : FileName);
        if (selected is null)
        {
            SetVerification(VerificationState.Warning, $"No entry for {FileName}",
                $"The pasted list has {entries.Count} checksums, but none is for this file name.");
            return false;
        }

        if (FilePath is null)
        {
            var algorithm = selected.AlgorithmHint?.Name ?? selected.NamedAlgorithm ?? $"a {selected.Bytes.Length * 8}-bit digest";
            SetVerification(VerificationState.Info, "Checksum ready",
                $"Expecting {algorithm}, in {selected.Notation} format. Drop the file to verify it.");
            return false;
        }

        expected = selected;
        return true;
    }

    private void SetVerification(VerificationState state, string title, string detail)
    {
        VerificationTitle = title;
        VerificationDetail = detail;
        Verification = state;
    }

    internal static string FormatBytes(double bytes)
    {
        string[] units = ["B", "KB", "MB", "GB", "TB"];
        var unit = 0;
        while (bytes >= 1000 && unit < units.Length - 1)
        {
            bytes /= 1000;
            unit++;
        }

        return unit == 0
            ? $"{bytes.ToString("0", CultureInfo.InvariantCulture)} B"
            : $"{bytes.ToString(bytes < 10 ? "0.0" : "0", CultureInfo.InvariantCulture)} {units[unit]}";
    }

    private static string FormatSeconds(TimeSpan elapsed) =>
        elapsed.TotalSeconds < 1
            ? $"{elapsed.TotalMilliseconds.ToString("0", CultureInfo.InvariantCulture)} ms"
            : $"{elapsed.TotalSeconds.ToString("0.0", CultureInfo.InvariantCulture)} s";
}

public sealed partial class AlgorithmToggleViewModel(FileHashViewModel owner, HashAlgorithmDescriptor descriptor, bool selected) : ViewModelBase
{
    public HashAlgorithmDescriptor Descriptor { get; } = descriptor;

    public string Name => Descriptor.Name;

    public string Summary => Descriptor.Summary;

    public SecurityLevel Security => Descriptor.Security;

    public bool IsStrong => Security == SecurityLevel.Strong;

    public bool IsWeak => Security == SecurityLevel.Weak;

    public bool IsBroken => Security == SecurityLevel.Broken;

    [ObservableProperty]
    public partial bool IsSelected { get; set; } = selected;

    partial void OnIsSelectedChanged(bool value) => _ = owner.RehashAsync();
}

public sealed partial class DigestRowViewModel(IAppServices services, DigestResult result) : ViewModelBase
{
    public DigestResult Result { get; } = result;

    public string Name => Result.Algorithm.Name;

    public string Digest => Result.Hex;

    public CopyFeedback Copy { get; } = new(services);

    [ObservableProperty]
    public partial bool IsMatch { get; set; }

    [RelayCommand]
    private Task CopyDigest() => Copy.CopyAsync(Digest);
}
