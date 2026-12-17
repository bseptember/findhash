using FindHash.Core.Encryption;
using FindHash.Core.Hashing;
using FindHash.Core.Insights;

namespace FindHash.Core.Tests;

public class InsightTests
{
    [Theory]
    [InlineData("0821234567")]
    [InlineData("+27 82 123 4567")]
    public void Phone_numbers_are_flagged_as_enumerable(string number)
    {
        var insight = InputInsights.Analyze(number, HashAlgorithmId.Sha256, keyed: false);

        Assert.Equal(Exposure.High, insight.Exposure);
        Assert.Contains("digits", insight.Title, StringComparison.Ordinal);
        Assert.Contains("10 billion", InputInsights.Analyze("0821234567", HashAlgorithmId.Sha256, false).Title, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("ada@example.com")]
    [InlineData("Ada")]
    [InlineData("Jean-Luc O'Neil")]
    public void Emails_and_names_are_flagged_as_guessable(string value) =>
        Assert.Equal(Exposure.High, InputInsights.Analyze(value, HashAlgorithmId.Sha256, false).Exposure);

    [Fact]
    public void Keyed_hashes_and_high_entropy_input_are_low_exposure()
    {
        Assert.Equal(Exposure.Low, InputInsights.Analyze("0821234567", HashAlgorithmId.Sha256, keyed: true).Exposure);
        Assert.Equal(Exposure.Low, InputInsights.Analyze("q7#Vt9!rL2@xW4$zK8&mP3*", HashAlgorithmId.Sha256, false).Exposure);
        Assert.Equal(Exposure.None, InputInsights.Analyze("  ", HashAlgorithmId.Sha256, false).Exposure);
    }

    [Theory]
    [InlineData(0.2, "under a second")]
    [InlineData(1.2, "about a second")]
    [InlineData(45, "about 45 seconds")]
    [InlineData(3600, "about 60 minutes")]
    [InlineData(7200, "about 2 hours")]
    [InlineData(86400 * 3, "about 3 days")]
    [InlineData(86400 * 365 * 5, "about 5 years")]
    public void Durations_read_naturally(double seconds, string expected) =>
        Assert.Equal(expected, InputInsights.FormatDuration(seconds));

    [Theory]
    [InlineData("", StrengthLevel.Empty)]
    [InlineData("password", StrengthLevel.VeryWeak)]
    [InlineData("Password1!", StrengthLevel.VeryWeak)]
    [InlineData("aaaaaaaaaaaaaaaa", StrengthLevel.VeryWeak)]
    [InlineData("abcdefghijklmnop", StrengthLevel.VeryWeak)]
    [InlineData("Password2024!", StrengthLevel.Weak)]
    [InlineData("P@ssw0rd2024!", StrengthLevel.Weak)]
    [InlineData("passwordpassword", StrengthLevel.Weak)]
    [InlineData("Tr0ub4dor&3", StrengthLevel.Strong)]
    [InlineData("correct horse battery staple", StrengthLevel.VeryStrong)]
    public void Passphrase_strength_is_sensible(string passphrase, StrengthLevel expected) =>
        Assert.Equal(expected, PassphraseStrength.Estimate(passphrase).Level);
}
