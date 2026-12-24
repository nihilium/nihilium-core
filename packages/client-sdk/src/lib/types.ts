

export type SelectableProcessor = {
    url: string;
    is_tor: boolean;
    jurisdiction: string;
    stake: bigint;
    name: string;
    /** The processor's staked Ethereum identity. */
    ethAddress: string;
    /**
     * keccak256 of the processor's hybrid verifying key, as registered on-chain. The key itself is
     * fetched from the processor and must hash to this value.
     */
    hybridKeyId?: string;
}


export type SelectableDataStream = {
    url: string;
    is_tor: boolean;
    jurisdiction: string;
    stake: bigint;
}