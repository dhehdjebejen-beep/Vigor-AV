using System.IO;
using VigorGui.Core;

namespace VigorGui;

/// <summary>Builds stable, bounded views once, off the dispatcher. Scores have
/// only 101 possible values, so two passes replace a full-corpus comparison sort.
/// Both views share row instances, including their reviewed action state.</summary>
internal sealed class DesktopResults
{
    internal const int RowLimit = 10_000;
    public IReadOnlyList<ThreatRow> All { get; }
    public IReadOnlyList<ThreatRow> Review { get; }
    public int ScoredCount { get; }
    public int ReviewCount { get; }

    public DesktopResults(IReadOnlyList<FileResult> files)
    {
        var allCounts = new int[101];
        var reviewCounts = new int[101];
        foreach (var file in files)
        {
            if (file.Score is < 0 or > 100) throw new InvalidDataException("Scanner score must be between 0 and 100.");
            allCounts[file.Score]++;
            if (NeedsReview(file)) { reviewCounts[file.Score]++; ReviewCount++; }
            if (file.Score > 0) ScoredCount++;
        }

        var all = new ThreatRow[Math.Min(RowLimit, files.Count)];
        var review = new ThreatRow[Math.Min(RowLimit, ReviewCount)];
        var allPositions = Positions(allCounts);
        var reviewPositions = Positions(reviewCounts);
        foreach (var file in files)
        {
            var allIndex = allPositions[file.Score]++;
            var reviewIndex = NeedsReview(file) ? reviewPositions[file.Score]++ : RowLimit;
            if (allIndex >= all.Length && reviewIndex >= review.Length) continue;
            var row = new ThreatRow(file);
            if (allIndex < all.Length) all[allIndex] = row;
            if (reviewIndex < review.Length) review[reviewIndex] = row;
        }
        All = all;
        Review = review;
    }

    private static bool NeedsReview(FileResult file) => file.Score > 0 || file.Status.Kind == "error";

    private static int[] Positions(int[] counts)
    {
        var positions = new int[counts.Length];
        var position = 0;
        for (var score = counts.Length - 1; score >= 0; score--)
        {
            positions[score] = position;
            position = Math.Min(RowLimit, position + counts[score]);
        }
        return positions;
    }
}
