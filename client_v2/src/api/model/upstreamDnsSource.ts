/**
 * Upstream DNS source list used for domain-specific routing
 */
export interface UpstreamDnsSource {
    id?: number;
    /** Source URL or absolute file path */
    url?: string;
    name?: string;
    enabled?: boolean;
    rules_count?: number;
    last_updated?: string;
}
