using System.Windows;

namespace VigorGui;

public partial class EulaWindow : Window
{
    public bool Accepted { get; private set; }

    public EulaWindow()
    {
        InitializeComponent();
        DataContext = UiText.Current;
    }

    private void Accept(object sender, RoutedEventArgs e)
    {
        Accepted = true;
        DialogResult = true;
    }

    private void Decline(object sender, RoutedEventArgs e)
    {
        Accepted = false;
        DialogResult = false;
    }
}
