using System.Collections.ObjectModel;
using Avalonia.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using FindHash.Core.Encryption;
using FindHash.Core.Identification;

namespace FindHash.App.ViewModels;

/// <summary>A one-click example on the Identify page.</summary>
public sealed partial class SampleViewModel(IdentifyViewModel owner, string label, string value, string? plaintext = null) : ViewModelBase
{
    public string Label { get; } = label;

    public string Value { get; } = value;

    public string? Plaintext { get; } = plaintext;

    [RelayCommand]
    private void Use() => owner.UseSample(this);
}

/// <summary>A group of formats the identifier knows, shown before anything is pasted.</summary>
public sealed record FamilyViewModel(Geometry Icon, string Title, string Members);

public sealed record CandidateViewModel(HashCandidate Candidate)
{
    public string Name => Candidate.Name;

    public string Description => Candidate.Description;

    public string LikelihoodText => Candidate.Likelihood switch
    {
        Likelihood.High => "Likely",
        Likelihood.Medium => "Possible",
        _ => "Rare",
    };

    public bool IsLikely => Candidate.Likelihood == Likelihood.High;

    public bool IsPossible => Candidate.Likelihood == Likelihood.Medium;

    public bool IsRare => Candidate.Likelihood == Likelihood.Low;

    public bool IsComputable => Candidate.IsComputable;
}

public sealed record DetailViewModel(string Key, string Value);

public sealed record RecipeViewModel(RecipeMatch Match)
{
    public string Recipe => Match.Recipe;

    public IReadOnlyList<string> Hints => Match.Hints.Count > 0 ? Match.Hints : ["Hashed exactly as typed, UTF-8, nothing added."];
}

/// <summary>Names the hash, then (given a candidate input) finds the exact recipe that produced it.</summary>
public sealed partial class IdentifyViewModel : PageViewModel
{
    private readonly MainWindowViewModel _main;

    public IdentifyViewModel(MainWindowViewModel main)
    {
        _main = main;
        Samples =
        [
            new(this, "SHA-256", "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", "hello"),
            new(this, "The echo bug", "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03", "hello"),
            new(this, "Hashed email", "86e0b9e56c17cc4d12387e1949b85053fbe73bc3ce5a1188713a9d300cc6133d", " Jane.Doe@Example.com "),
            new(this, "bcrypt", "$2b$12$raiAx/8B8LAh9QJi6fskb.OZoHg2s9T.qEqQXBOwC.fdPsXsepxVW"),
            new(this, "Argon2id", "$argon2id$v=19$m=65536,t=3,p=4$35sTonQOgZDSes/53/tf6w$Jh7PGCzFonmAECJqu5gbEZnehkCLezomOxnOukv8zQQ"),
            new(this, "/etc/shadow", "$y$j9T$Epbuhoanbi3mmKNfztrSN.$OWfIqvts6b9ERhLDQphZliTozIoDh/zmiRlax3skRE0"),
            new(this, "JWT", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"),
        ];
        Families =
        [
            new(Icons.Hash, "Raw digests", "MD5, SHA-1, SHA-2, SHA-3, NTLM, RIPEMD, BLAKE, Whirlpool, CRC and xxHash, in hex or Base64, ranked by how likely each is."),
            new(Icons.ShieldLock, "Password hashes", "bcrypt, Argon2, scrypt, yescrypt, sha512crypt, md5crypt, PBKDF2 and phpass, with cost, memory and salt decoded."),
            new(Icons.Key, "Framework formats", "Django, Werkzeug, ASP.NET Core Identity, LDAP {SSHA}, MySQL, PostgreSQL MD5 and SCRAM, Cisco types 8 and 9."),
            new(Icons.AlertCircle, "Things that are not hashes", "JWTs and UUIDs are decoded and explained; SRI and OCI digests and FindHash tokens are read too."),
        ];
    }

    public override string Title => "Identify";

    public override string Subtitle => "Paste any hash and FindHash names it. Add the input and it finds the exact recipe.";

    public override Geometry Icon => Icons.Fingerprint;

    public IReadOnlyList<SampleViewModel> Samples { get; }

    public IReadOnlyList<FamilyViewModel> Families { get; }

    [ObservableProperty]
    public partial string Input { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string Plaintext { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string RecipeKey { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasResult), nameof(Kind), nameof(Summary), nameof(IsRecognized), nameof(CanSearchRecipe), nameof(IsVaultToken))]
    public partial IdentificationResult? Result { get; set; }

    public ObservableCollection<CandidateViewModel> Candidates { get; } = [];

    public ObservableCollection<DetailViewModel> Details { get; } = [];

    public ObservableCollection<RecipeViewModel> Recipes { get; } = [];

    [ObservableProperty]
    public partial bool NoRecipe { get; set; }

    [ObservableProperty]
    public partial string NoRecipeText { get; set; } = string.Empty;

    public bool HasResult => Result is not null;

    public bool IsRecognized => Result?.IsRecognized == true;

    public string Kind => Result?.Kind ?? string.Empty;

    public string Summary => Result?.Summary ?? string.Empty;

    public bool CanSearchRecipe => Result?.Digest is not null;

    public bool IsVaultToken => Vault.LooksLikeToken(Input) && IsRecognized;

    public bool HasRecipes => Recipes.Count > 0;

    public bool HasDetails => Details.Count > 0;

    internal void UseSample(SampleViewModel sample)
    {
        Input = sample.Value;
        Plaintext = sample.Plaintext ?? string.Empty;
    }

    [RelayCommand]
    private async Task OpenInEncrypt()
    {
        _main.Navigate(_main.Encrypt);
        await _main.Encrypt.OpenTokenAsync(Input.Trim());
    }

    partial void OnInputChanged(string value)
    {
        Result = string.IsNullOrWhiteSpace(value) ? null : HashIdentifier.Identify(value);
        Candidates.Clear();
        Details.Clear();
        if (Result is not null)
        {
            foreach (var candidate in Result.Candidates)
            {
                Candidates.Add(new CandidateViewModel(candidate));
            }

            foreach (var (key, detail) in Result.Details)
            {
                Details.Add(new DetailViewModel(key, detail));
            }
        }

        OnPropertyChanged(nameof(HasDetails));
        FindRecipes();
    }

    partial void OnPlaintextChanged(string value) => FindRecipes();

    partial void OnRecipeKeyChanged(string value) => FindRecipes();

    private void FindRecipes()
    {
        Recipes.Clear();
        NoRecipe = false;
        if (Result?.Digest is { } digest && Plaintext.Length > 0)
        {
            foreach (var match in RecipeFinder.Find(digest, Plaintext, RecipeKey))
            {
                Recipes.Add(new RecipeViewModel(match));
            }

            NoRecipe = Recipes.Count == 0;
            NoRecipeText = $"No recipe turns that text into this hash. Tried every {digest.Length * 8}-bit algorithm with trimming, casing, newline and UTF-16 variants{(RecipeKey.Length > 0 ? ", with and without your HMAC key" : string.Empty)}.";
        }

        OnPropertyChanged(nameof(HasRecipes));
    }
}
