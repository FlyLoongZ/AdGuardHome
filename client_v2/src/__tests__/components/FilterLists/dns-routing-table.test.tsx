import { describe, it, expect, vi } from 'vitest';
import { render, screen, fireEvent } from '@solidjs/testing-library';

import { DnsRoutingTable } from 'panel/components/FilterLists/blocks/DnsRoutingTable/DnsRoutingTable';
import type { UpstreamDnsSource } from 'panel/stores/upstreamDnsSources';
import { copy } from 'panel/__tests__/helpers/copy';

const SOURCES: UpstreamDnsSource[] = [
    {
        id: 1,
        name: 'first.example',
        url: 'https://example.test/first.txt',
        enabled: true,
        rulesCount: 12,
        lastUpdated: '2026-12-13T10:00:00Z',
    },
    {
        id: 2,
        name: 'second.example',
        url: '/tmp/second.txt',
        enabled: false,
        rulesCount: 0,
        lastUpdated: '',
    },
];

const renderTable = (sources: UpstreamDnsSource[] = SOURCES) => {
    const onToggle = vi.fn();
    const onEdit = vi.fn();
    const onDelete = vi.fn();

    render(() => (
        <DnsRoutingTable
            sources={sources}
            processingSet={false}
            processingRemove={false}
            disabledByFile={false}
            onToggle={onToggle}
            onEdit={onEdit}
            onDelete={onDelete}
        />
    ));

    return { onToggle, onEdit, onDelete };
};

describe('DnsRoutingTable', () => {
    it('renders the source name and its switch inside one cell', () => {
        renderTable();

        const name = screen.getByText(SOURCES[0].name);
        const [firstSwitch] = screen.getAllByRole('checkbox');

        expect(name.parentElement).toContainElement(firstSwitch);
    });

    it('renders the same column headers as the blocklist table', () => {
        renderTable();

        expect(screen.getByTestId('table-header-name')).toHaveTextContent(copy('name_label'));
        expect(screen.getByTestId('table-header-url')).toHaveTextContent(copy('source_label'));
        expect(screen.getByTestId('table-header-rulesCount')).toHaveTextContent(
            copy('rules_label'),
        );
        expect(screen.getByTestId('table-header-lastUpdated')).toHaveTextContent(
            copy('last_updated_label'),
        );
    });

    it('toggles only the clicked row', () => {
        const { onToggle } = renderTable();

        fireEvent.click(screen.getAllByRole('checkbox')[1]);

        expect(onToggle).toHaveBeenCalledTimes(1);
        expect(onToggle).toHaveBeenCalledWith(SOURCES[1]);
    });

    it('does not render a per-source error any more', () => {
        const withRemovedError = {
            ...SOURCES[0],
            lastError: 'source is broken',
        } as UpstreamDnsSource;

        renderTable([withRemovedError]);

        expect(screen.queryByText('source is broken')).not.toBeInTheDocument();
    });
});
