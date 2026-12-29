package dev.sebastiano.remozio.android.requests

import androidx.compose.runtime.Composable
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import dev.remozio.protocol.CborValue
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.relay.MacProblem

/** Why the last attempt to reach each Mac failed. It only explains [MacLink.UNREACHABLE], so a short interruption shows nothing. */
internal val LocalMacProblems = compositionLocalOf<Map<CborValue.Bytes, MacProblem>> { emptyMap() }

@Composable
internal fun macProblem(recordID: CborValue.Bytes, link: MacLink): MacProblem? =
    LocalMacProblems.current[recordID].takeIf { link == MacLink.UNREACHABLE }

/** For the line of a Mac. */
@Composable
internal fun problemLine(problem: MacProblem): String = when (problem) {
    MacProblem.Asleep -> stringResource(R.string.macs_line_asleep)
    MacProblem.PhoneOffline -> stringResource(R.string.macs_line_phone_offline)
    MacProblem.NoRelay, MacProblem.NoAccess -> stringResource(R.string.macs_line_not_from_here)
    is MacProblem.DailyLimit -> stringResource(R.string.macs_line_not_from_here_until, limitEnd(problem))
}

/** For a place that already says that the phone cannot reach the Mac. */
@Composable
internal fun problemDetail(problem: MacProblem): String = when (problem) {
    MacProblem.Asleep -> stringResource(R.string.problem_asleep)
    MacProblem.PhoneOffline -> stringResource(R.string.problem_phone_offline)
    MacProblem.NoRelay -> stringResource(R.string.problem_no_relay)
    MacProblem.NoAccess -> stringResource(R.string.problem_no_access)
    is MacProblem.DailyLimit -> stringResource(R.string.problem_daily_limit, limitEnd(problem))
}

/** The end of the limit is always less than a day away, so the time alone is clear. */
@Composable
private fun limitEnd(problem: MacProblem.DailyLimit) =
    android.text.format.DateFormat.getTimeFormat(LocalContext.current).format(java.util.Date(problem.until))
