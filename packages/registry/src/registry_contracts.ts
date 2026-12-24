export type RegistryContracts = {

    [chainId: number]: {
        processorRegistry: string;
        datastreamRegistry: string;
        conditionVerifierRegistry: string;
        slashingAuthority: string;
    }
}
export const registryContracts: RegistryContracts = {
    // Sepolia (see deployments-11155111.json).
    11155111: {
        processorRegistry: "0x7539fc08044e0be96ed48F33Ce47da0a76Bc6246",
        datastreamRegistry: "0xD609037d972551292dE88C3F7FE9c615C35a268e",
        conditionVerifierRegistry: "0xf9481Ea865977c3de8107dAA448Db80C9E5dBc45",
        slashingAuthority: "0xb9b568341B9e035BB12CD385F203e1a8f4dA6141",
    },
    13113: {
        processorRegistry: "0x0000000000000000000000000000000000000000",
        datastreamRegistry: "0x0000000000000000000000000000000000000000",
        conditionVerifierRegistry: "0x0000000000000000000000000000000000000000",
        slashingAuthority: "0x0000000000000000000000000000000000000000",
    },
}