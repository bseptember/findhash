using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using FindHash.Core.Hashing;

namespace FindHash.App.Controls;

/// <summary>A small pill saying how much an algorithm can be trusted: strong, weak, broken or checksum.</summary>
public sealed class SecurityBadge : Border
{
    public static readonly StyledProperty<SecurityLevel> LevelProperty =
        AvaloniaProperty.Register<SecurityBadge, SecurityLevel>(nameof(Level));

    private readonly TextBlock _text = new()
    {
        FontSize = 11,
        FontWeight = FontWeight.SemiBold,
        VerticalAlignment = Avalonia.Layout.VerticalAlignment.Center,
    };

    public SecurityBadge()
    {
        Child = _text;
        Update();
    }

    public SecurityLevel Level
    {
        get => GetValue(LevelProperty);
        set => SetValue(LevelProperty, value);
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == LevelProperty)
        {
            Update();
        }
    }

    private void Update()
    {
        _text.Text = Level switch
        {
            SecurityLevel.Strong => "strong",
            SecurityLevel.Weak => "weak",
            SecurityLevel.Broken => "broken",
            _ => "checksum",
        };

        Classes.Set("strong", Level == SecurityLevel.Strong);
        Classes.Set("weak", Level == SecurityLevel.Weak);
        Classes.Set("broken", Level == SecurityLevel.Broken);
        Classes.Set("checksum", Level == SecurityLevel.Checksum);
        ToolTip.SetTip(this, Level switch
        {
            SecurityLevel.Strong => "No practical attack is known.",
            SecurityLevel.Weak => "Collisions have been produced: do not rely on it against an adversary.",
            SecurityLevel.Broken => "Collisions are cheap: fine for spotting accidental corruption only.",
            _ => "Not a cryptographic hash: detects accidents, not tampering.",
        });
    }
}
