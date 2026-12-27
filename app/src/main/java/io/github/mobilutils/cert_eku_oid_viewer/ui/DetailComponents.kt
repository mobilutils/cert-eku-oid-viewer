package io.github.mobilutils.cert_eku_oid_viewer.ui

import androidx.annotation.DrawableRes
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.wrapContentHeight
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.selection.DisableSelection
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import io.github.mobilutils.cert_eku_oid_viewer.R
import io.github.mobilutils.cert_eku_oid_viewer.model.ValidityStatus
import io.github.mobilutils.cert_eku_oid_viewer.ui.theme.LocalSemanticColors
import io.github.mobilutils.cert_eku_oid_viewer.ui.theme.MonoBody
import io.github.mobilutils.cert_eku_oid_viewer.ui.theme.MonoMicro

/**
 * Reusable UI building blocks shared across certificate detail sections, home view, and CA sheet.
 */
@Composable
internal fun CollapsibleSection(
    title: String,
    @DrawableRes iconRes: Int,
    isExpanded: Boolean,
    onToggle: () -> Unit,
    badge: String? = null,
    content: @Composable () -> Unit,
) {
    val chevronRotation by animateFloatAsState(
        targetValue = if (isExpanded) 180f else 0f,
        label = "SectionChevron",
    )

    val sectionStateDesc = stringResource(
        if (isExpanded) R.string.state_expanded else R.string.state_collapsed,
    )

    Column(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 48.dp)
                .semantics { stateDescription = sectionStateDesc }
                .clickable(role = Role.Button, onClick = onToggle)
                .padding(vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                painter = painterResource(iconRes),
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(18.dp),
            )
            Spacer(modifier = Modifier.width(10.dp))
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.weight(1f),
            )
            if (badge != null) {
                Text(
                    text = badge,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(end = 6.dp),
                )
            }
            Icon(
                painter = painterResource(R.drawable.ic_expand_more),
                contentDescription = stringResource(
                    if (isExpanded) R.string.action_collapse_section else R.string.action_expand_section,
                    title,
                ),
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier
                    .size(18.dp)
                    .rotate(chevronRotation),
            )
        }

        AnimatedVisibility(visible = isExpanded) {
            SelectionContainer {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = 28.dp, bottom = 10.dp),
                ) {
                    content()
                }
            }
        }

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
    }
}

@Composable
internal fun FieldRow(
    label: String,
    value: String,
    mono: Boolean = true,
    valueColor: Color = Color.Unspecified,
    onCopy: (() -> Unit)? = null,
) {
    CopyableDetailRow(
        label = label,
        value = value,
        mono = mono,
        valueColor = valueColor,
        verticalPadding = 5.dp,
        onCopy = onCopy,
    )
}

@Composable
internal fun CopyableDetailRow(
    label: String,
    value: String,
    uppercaseLabel: Boolean = true,
    labelStyle: TextStyle = MaterialTheme.typography.labelSmall,
    labelColor: Color = MaterialTheme.colorScheme.onSurfaceVariant,
    mono: Boolean = true,
    valueColor: Color = Color.Unspecified,
    valueTopPadding: Dp = 1.dp,
    verticalPadding: Dp = 4.dp,
    headerBadges: @Composable () -> Unit = {},
    subtitleOid: String? = null,
    footerOid: String? = null,
    onCopy: (() -> Unit)? = null,
) {
    val copyValueLabel = stringResource(R.string.action_copy_value)
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .then(
                if (onCopy != null) {
                    Modifier
                        .heightIn(min = 48.dp)
                        .clickable(onClickLabel = copyValueLabel) { onCopy() }
                } else {
                    Modifier
                }
            )
            .padding(vertical = verticalPadding),
        verticalArrangement = Arrangement.Center,
    ) {
        DisableSelection {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text(
                    text = if (uppercaseLabel) label.uppercase() else label,
                    style = labelStyle,
                    color = labelColor,
                    modifier = Modifier.weight(1f),
                )
                headerBadges()
                if (onCopy != null) {
                    Icon(
                        painter = painterResource(R.drawable.ic_copy),
                        contentDescription = stringResource(R.string.action_copy_field, label),
                        tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f),
                        modifier = Modifier.size(13.dp),
                    )
                }
            }
        }
        subtitleOid?.let { oid ->
            Text(
                text = oid,
                style = MonoMicro,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Text(
            text = value,
            style = if (mono) MonoBody else MaterialTheme.typography.bodyMedium,
            color = if (valueColor == Color.Unspecified) MaterialTheme.colorScheme.onSurface else valueColor,
            modifier = Modifier.padding(top = valueTopPadding),
        )
        footerOid?.let { oid ->
            Text(
                text = oid,
                style = MonoMicro,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
internal fun ExpandableTextToggle(
    expanded: Boolean,
    onToggle: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Text(
        text = stringResource(
            if (expanded) R.string.action_show_less else R.string.action_show_more
        ).uppercase(),
        style = MaterialTheme.typography.labelSmall,
        color = MaterialTheme.colorScheme.primary,
        modifier = modifier
            .heightIn(min = 48.dp)
            .clickable(role = Role.Button, onClick = onToggle)
            .wrapContentHeight(Alignment.CenterVertically),
    )
}

internal data class ValidityBadgeStyle(
    val label: String,
    val containerColor: Color,
    val contentColor: Color,
    val textColor: Color,
)

@Composable
internal fun validityBadgeStyle(
    status: ValidityStatus,
    warnOnChainMismatch: Boolean = false,
): ValidityBadgeStyle {
    val semantic = LocalSemanticColors.current
    return when (status) {
        ValidityStatus.VALID -> ValidityBadgeStyle(
            label = stringResource(R.string.badge_valid),
            containerColor = if (warnOnChainMismatch) semantic.warningContainer else semantic.validContainer,
            contentColor = if (warnOnChainMismatch) semantic.onWarningContainer else semantic.onValidContainer,
            textColor = semantic.validText,
        )
        ValidityStatus.EXPIRING_SOON -> ValidityBadgeStyle(
            label = stringResource(R.string.badge_expiring_soon),
            containerColor = semantic.warningContainer,
            contentColor = semantic.onWarningContainer,
            textColor = semantic.warningText,
        )
        ValidityStatus.EXPIRED -> ValidityBadgeStyle(
            label = stringResource(R.string.badge_expired),
            containerColor = MaterialTheme.colorScheme.errorContainer,
            contentColor = MaterialTheme.colorScheme.onErrorContainer,
            textColor = MaterialTheme.colorScheme.error,
        )
        ValidityStatus.NOT_YET_VALID -> ValidityBadgeStyle(
            label = stringResource(R.string.badge_not_yet_valid),
            containerColor = MaterialTheme.colorScheme.errorContainer,
            contentColor = MaterialTheme.colorScheme.onErrorContainer,
            textColor = MaterialTheme.colorScheme.error,
        )
        ValidityStatus.INVALID_WINDOW -> ValidityBadgeStyle(
            label = stringResource(R.string.badge_invalid_window),
            containerColor = MaterialTheme.colorScheme.errorContainer,
            contentColor = MaterialTheme.colorScheme.onErrorContainer,
            textColor = MaterialTheme.colorScheme.error,
        )
    }
}

@Composable
internal fun MicroLabel(
    text: String,
    topPadding: Int = 0,
) {
    DisableSelection {
        Text(
            text = text.uppercase(),
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(top = topPadding.dp, bottom = 2.dp),
        )
    }
}

@Composable
internal fun InfoChip(text: String) {
    Surface(
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        shape = RoundedCornerShape(50),
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
        )
    }
}

@Composable
internal fun StatusPill(
    text: String,
    containerColor: Color,
    contentColor: Color,
    selected: Boolean? = null,
    onClickLabel: String? = null,
    onClick: (() -> Unit)? = null,
) {
    Surface(
        color = containerColor,
        shape = RoundedCornerShape(50),
        modifier = if (onClick != null) {
            Modifier
                .semantics {
                    if (selected != null) {
                        this.selected = selected
                    }
                }
                .clickable(role = Role.Button, onClickLabel = onClickLabel, onClick = onClick)
        } else {
            Modifier
        },
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.Medium,
            color = contentColor,
            maxLines = 1,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
        )
    }
}

@Composable
internal fun CompactSearchField(
    query: String,
    onQueryChange: (String) -> Unit,
    placeholder: String,
    modifier: Modifier = Modifier,
) {
    DisableSelection {
        Surface(
            color = MaterialTheme.colorScheme.surfaceContainerHigh,
            shape = RoundedCornerShape(8.dp),
            modifier = modifier.fillMaxWidth(),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp)
                    .padding(horizontal = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(
                    painter = painterResource(R.drawable.ic_search),
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(15.dp),
                )
                Spacer(modifier = Modifier.width(8.dp))
                BasicTextField(
                    value = query,
                    onValueChange = onQueryChange,
                    singleLine = true,
                    textStyle = MaterialTheme.typography.bodySmall.copy(
                        color = MaterialTheme.colorScheme.onSurface,
                    ),
                    cursorBrush = SolidColor(MaterialTheme.colorScheme.primary),
                    modifier = Modifier
                        .weight(1f)
                        .semantics { contentDescription = placeholder },
                    decorationBox = { innerTextField ->
                        Box(contentAlignment = Alignment.CenterStart) {
                            if (query.isEmpty()) {
                                Text(
                                    text = placeholder,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            innerTextField()
                        }
                    },
                )
                if (query.isNotEmpty()) {
                    Box(
                        modifier = Modifier
                            .size(48.dp)
                            .clickable { onQueryChange("") },
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            painter = painterResource(R.drawable.ic_close),
                            contentDescription = stringResource(R.string.action_clear_search),
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(14.dp),
                        )
                    }
                }
            }
        }
    }
}
