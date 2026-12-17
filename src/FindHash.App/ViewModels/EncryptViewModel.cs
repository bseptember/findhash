using System.Buffers.Text;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Security.Cryptography;
using Avalonia.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using FindHash.App.Services;
using FindHash.Core.Encryption;

namespace FindHash.App.ViewModels;

public enum DecryptState
{
    None,
    Success,
    Failed,
}

public sealed record StrengthSegment(bool IsOn, bool IsWeak, bool IsFair, bool IsStrong);

/// <summary>
/// v1 encrypted with a random key that vanished when the app closed, a single IV reused for every
/// message and no integrity check. v2 derives the key from a passphrase (PBKDF2-HMAC-SHA256,
/// 600,000 iterations), uses a fresh salt and nonce per token, and authenticates everything with
/// AES-256-GCM, so tokens survive restarts, move between machines, and cannot be altered.
/// </summary>
public sealed partial class EncryptViewModel : PageViewModel
{
    private readonly IAppServices _services;
    private readonly MainWindowViewModel _main;
    private string? _tamperNote;

    public EncryptViewModel(IAppServices services, MainWindowViewModel main)
    {
        _services = services;
        _main = main;
        TokenCopy = new CopyFeedback(services);
        Segments = BuildSegments(PassphraseStrength.Estimate(string.Empty));
    }

    public override string Title => "Encrypt";

    public override string Subtitle => "Lock details or messages with a passphrase. Tamper with a single bit and decryption refuses.";

    public override Geometry Icon => Icons.Lock;

    /// <summary>PBKDF2 work factor; lowered only by tests.</summary>
    internal int Iterations { get; set; } = Vault.DefaultIterations;

    public CopyFeedback TokenCopy { get; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Strength), nameof(StrengthBits))]
    [NotifyCanExecuteChangedFor(nameof(EncryptCommand), nameof(DecryptCommand))]
    public partial string Passphrase { get; set; } = string.Empty;

    [ObservableProperty]
    public partial bool RevealPassphrase { get; set; }

    public StrengthEstimate Strength => PassphraseStrength.Estimate(Passphrase);

    public string StrengthBits => Strength.Bits > 0 ? $"≈{Strength.Bits.ToString("0", CultureInfo.InvariantCulture)} bits" : string.Empty;

    [ObservableProperty]
    public partial IReadOnlyList<StrengthSegment> Segments { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(EncryptText), nameof(ModeIndex))]
    public partial bool EncryptDetails { get; set; } = true;

    public bool EncryptText => !EncryptDetails;

    /// <summary>0 = the details from the Hash page, 1 = a free-form message.</summary>
    public int ModeIndex
    {
        get => EncryptDetails ? 0 : 1;
        set => EncryptDetails = value != 1;
    }

    [ObservableProperty]
    public partial string CustomText { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasDetails))]
    public partial IReadOnlyList<RecordField> DetailPreview { get; set; } = [];

    public bool HasDetails => DetailPreview.Count > 0;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(EncryptCommand), nameof(DecryptCommand))]
    public partial bool IsWorking { get; set; }

    [ObservableProperty]
    public partial string? EncryptError { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasLastEntry))]
    public partial VaultEntryViewModel? LastEntry { get; set; }

    public bool HasLastEntry => LastEntry is not null;

    public ObservableCollection<VaultEntryViewModel> History { get; } = [];

    public bool HasHistory => History.Count > 0;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(DecryptCommand))]
    public partial string TokenInput { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasOutcome), nameof(IsSuccess), nameof(IsFailure), nameof(OutcomeIcon))]
    public partial DecryptState Outcome { get; set; }

    [ObservableProperty]
    public partial string OutcomeTitle { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string OutcomeDetail { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasDecryptedFields))]
    public partial IReadOnlyList<RecordField> DecryptedFields { get; set; } = [];

    [ObservableProperty]
    public partial string? DecryptedText { get; set; }

    public bool HasDecryptedFields => DecryptedFields.Count > 0;

    public bool HasOutcome => Outcome != DecryptState.None;

    public bool IsSuccess => Outcome == DecryptState.Success;

    public bool IsFailure => Outcome == DecryptState.Failed;

    public Geometry OutcomeIcon => IsSuccess ? Icons.ShieldCheck : Icons.CloseCircle;

    public override void OnNavigatedTo() => DetailPreview = _main.Hash.CurrentRecord();

    [RelayCommand(CanExecute = nameof(CanEncrypt))]
    private async Task Encrypt()
    {
        EncryptError = null;
        SecretPayload payload;
        if (EncryptDetails)
        {
            DetailPreview = _main.Hash.CurrentRecord();
            if (DetailPreview.Count == 0)
            {
                EncryptError = "Your details are empty. Fill them in on the Hash page, or switch to a message.";
                return;
            }

            payload = new RecordSecret(DetailPreview);
        }
        else
        {
            if (CustomText.Length == 0)
            {
                EncryptError = "Type a message to encrypt.";
                return;
            }

            payload = new TextSecret(CustomText);
        }

        IsWorking = true;
        try
        {
            var passphrase = Passphrase;
            var iterations = Iterations;
            var token = await Task.Run(() => Vault.Seal(payload, passphrase, iterations));
            var entry = new VaultEntryViewModel(this, _services, History.Count + 1, token, payload, DateTime.Now);
            History.Insert(0, entry);
            OnPropertyChanged(nameof(HasHistory));
            LastEntry = entry;
        }
        finally
        {
            IsWorking = false;
        }
    }

    private bool CanEncrypt() => Passphrase.Length > 0 && !IsWorking;

    [RelayCommand(CanExecute = nameof(CanDecrypt))]
    private async Task Decrypt()
    {
        var tamperNote = _tamperNote;
        _tamperNote = null;
        DecryptedFields = [];
        DecryptedText = null;
        IsWorking = true;
        try
        {
            var token = TokenInput;
            var passphrase = Passphrase;
            var payload = await Task.Run(() => Vault.Open(token, passphrase));
            Vault.TryInspect(token, out var info);
            switch (payload)
            {
                case RecordSecret record:
                    DecryptedFields = record.Fields;
                    break;
                case TextSecret text:
                    DecryptedText = text.Text;
                    break;
            }

            SetOutcome(DecryptState.Success, "Authentic and decrypted",
                $"The AES-256-GCM tag verified, so not a single bit was changed. Key derived with {info?.Iterations ?? Iterations:N0} PBKDF2 iterations.");
        }
        catch (DecryptionFailedException) when (tamperNote is not null)
        {
            SetOutcome(DecryptState.Failed, "Tampering detected", tamperNote);
        }
        catch (DecryptionFailedException)
        {
            SetOutcome(DecryptState.Failed, "Authentication failed",
                "Wrong passphrase, or the token was modified. AES-GCM releases nothing it cannot authenticate.");
        }
        catch (InvalidTokenException ex)
        {
            SetOutcome(DecryptState.Failed, "Not a valid token", ex.Message);
        }
        finally
        {
            IsWorking = false;
        }
    }

    private bool CanDecrypt() => Passphrase.Length > 0 && TokenInput.Trim().Length > 0 && !IsWorking;

    [RelayCommand]
    private void RestoreDetails()
    {
        _main.Hash.LoadRecord(DecryptedFields);
        _main.Navigate(_main.Hash);
    }

    [RelayCommand]
    private Task CopyLastToken() => TokenCopy.CopyAsync(LastEntry?.Token);

    /// <summary>Loads a token into the decrypt box (from the history or the Identify page) and decrypts it.</summary>
    public async Task OpenTokenAsync(string token, string? tamperNote = null)
    {
        TokenInput = token;
        SetOutcome(DecryptState.None, string.Empty, string.Empty);
        DecryptedFields = [];
        DecryptedText = null;
        if (Passphrase.Length == 0)
        {
            SetOutcome(DecryptState.Failed, "Passphrase needed", "Enter the passphrase this token was made with, then press Decrypt.");
            return;
        }

        if (DecryptCommand.CanExecute(null))
        {
            _tamperNote = tamperNote;
            await DecryptCommand.ExecuteAsync(null);
        }
    }

    /// <summary>Flips one random bit in the middle of the ciphertext, then tries to decrypt it.</summary>
    internal async Task TamperAsync(VaultEntryViewModel entry)
    {
        // The demonstration only means something if the untouched token opens: otherwise the
        // refusal would come from the passphrase, not from the flipped bit.
        if (Passphrase.Length > 0 && !IsWorking)
        {
            var passphrase = Passphrase;
            IsWorking = true;
            try
            {
                await Task.Run(() => Vault.Open(entry.Token, passphrase));
            }
            catch (DecryptionFailedException)
            {
                TokenInput = entry.Token;
                DecryptedFields = [];
                DecryptedText = null;
                SetOutcome(DecryptState.Failed, "Wrong passphrase",
                    "The tamper test needs the passphrase this token was made with: even the untouched token does not open with the one entered.");
                return;
            }
            finally
            {
                IsWorking = false;
            }
        }

        var data = Base64Url.DecodeFromChars(entry.Token.AsSpan(Vault.TokenPrefix.Length));
        var index = Vault.HeaderSize + ((data.Length - Vault.HeaderSize - Vault.TagSize) / 2);
        var bit = RandomNumberGenerator.GetInt32(8);
        data[index] ^= (byte)(1 << bit);
        await OpenTokenAsync(
            Vault.TokenPrefix + Base64Url.EncodeToString(data),
            $"Bit {bit} of byte {index} (of {data.Length}) was flipped inside the ciphertext. The AES-GCM tag no longer verifies, so nothing at all is decrypted.");
    }

    partial void OnPassphraseChanged(string value) => Segments = BuildSegments(Strength);

    private void SetOutcome(DecryptState state, string title, string detail)
    {
        OutcomeTitle = title;
        OutcomeDetail = detail;
        Outcome = state;
    }

    private static StrengthSegment[] BuildSegments(StrengthEstimate estimate)
    {
        var lit = estimate.Level switch
        {
            StrengthLevel.Empty => 0,
            StrengthLevel.VeryWeak => 1,
            StrengthLevel.Weak => 2,
            StrengthLevel.Fair => 3,
            StrengthLevel.Strong => 4,
            _ => 5,
        };

        return [.. Enumerable.Range(0, 5).Select(i => new StrengthSegment(
            IsOn: i < lit,
            IsWeak: lit <= 2,
            IsFair: lit == 3,
            IsStrong: lit >= 4))];
    }
}

public sealed partial class VaultEntryViewModel : ViewModelBase
{
    private readonly EncryptViewModel _owner;

    public VaultEntryViewModel(EncryptViewModel owner, IAppServices services, int number, string token, SecretPayload payload, DateTime created)
    {
        _owner = owner;
        Number = number;
        Token = token;
        Copy = new CopyFeedback(services);
        Created = created.ToString("HH:mm:ss", CultureInfo.InvariantCulture);
        Summary = payload switch
        {
            RecordSecret record => $"{record.Fields.Count} field{(record.Fields.Count == 1 ? string.Empty : "s")} · {string.Join(", ", record.Fields.Select(f => f.Label))}",
            TextSecret text => $"Message · {text.Text.Length} characters",
            _ => string.Empty,
        };
    }

    public int Number { get; }

    public string Label => $"#{Number}";

    public string Token { get; }

    public string Preview => Token.Length <= 44 ? Token : $"{Token[..30]}…{Token[^12..]}";

    public string Summary { get; }

    public string Created { get; }

    public CopyFeedback Copy { get; }

    [RelayCommand]
    private Task CopyToken() => Copy.CopyAsync(Token);

    [RelayCommand]
    private Task Open() => _owner.OpenTokenAsync(Token);

    [RelayCommand]
    private Task Tamper() => _owner.TamperAsync(this);
}
