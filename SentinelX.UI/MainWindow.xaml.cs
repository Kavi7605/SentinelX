using System;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Media;
using System.Windows.Threading;

namespace SentinelX.UI
{
    public partial class MainWindow : Window
    {
        // 🔥 Adjust this path if needed
        private string exePath = @"C:\Kavi\Work\Degree\Projects\SentinelX\x64\Debug\SentinelX.EngineTest.exe";
        private string logPath = @"C:\Kavi\Work\Degree\Projects\SentinelX\x64\Debug\SentinelX.log";
        private DispatcherTimer autoTimer;
        private bool isScanning = false;

        public MainWindow()
        {
            InitializeComponent();

            autoTimer = new DispatcherTimer();
            autoTimer.Interval = TimeSpan.FromSeconds(5);
            autoTimer.Tick += AutoTimer_Tick;
        }
        private async void AutoTimer_Tick(object sender, EventArgs e)
        {
            await RunScanAsync();
        }
        private async Task RunScanAsync()
        {
            if (isScanning) return;

            isScanning = true;

            try
            {
                TotalText.Text = "Total Processes: ...";
                CrossViewText.Text = "Cross-View Mismatches: ...";
                IntegrityText.Text = "Integrity Warnings: ...";
                TerminatedText.Text = "Terminated Processes: ...";
                RiskText.Text = "Scanning...";
                RiskText.Foreground = Brushes.Blue;

                SuspiciousList.Items.Clear();

                await Task.Delay(200);

                var process = new Process();
                process.StartInfo.FileName = exePath;
                process.StartInfo.CreateNoWindow = true;
                process.StartInfo.UseShellExecute = false;

                process.Start();
                await process.WaitForExitAsync();

                LoadResultsFromLog();
            }
            catch (Exception ex)
            {
                MessageBox.Show("Error: " + ex.Message);
            }
            finally
            {
                isScanning = false;
            }
        }
        private void AutoRefreshCheck_Checked(object sender, RoutedEventArgs e)
        {
            autoTimer.Start();
        }

        private void AutoRefreshCheck_Unchecked(object sender, RoutedEventArgs e)
        {
            autoTimer.Stop();
        }

        private async void RunScan_Click(object sender, RoutedEventArgs e)
        {
            await RunScanAsync();
        }

        private void LoadResultsFromLog()
        {
            if (!File.Exists(logPath))
            {
                MessageBox.Show("Log file not found!");
                return;
            }

            var lines = File.ReadAllLines(logPath, Encoding.UTF8);

            SuspiciousList.Items.Clear();

            foreach (var line in lines)
            {
                if (line.Contains("Total Processes"))
                    TotalText.Text = line;

                else if (line.Contains("Cross-View Mismatches"))
                    CrossViewText.Text = line;

                else if (line.Contains("Integrity Warnings"))
                    IntegrityText.Text = line;

                else if (line.Contains("Terminated Processes"))
                    TerminatedText.Text = line;

                else if (line.Contains("Overall Risk"))
                {
                    RiskText.Text = line;

                    if (line.Contains("HIGH"))
                        RiskText.Foreground = Brushes.Red;
                    else if (line.Contains("MODERATE"))
                        RiskText.Foreground = Brushes.Orange;
                    else
                        RiskText.Foreground = Brushes.Green;
                }
                else if (line.StartsWith("PID"))
                {
                    SuspiciousList.Items.Add(line);
                }
            }
        }
    }
}