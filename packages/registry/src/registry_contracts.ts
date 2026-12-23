export type RegistryContracts = {

    [chainId: number]: {
        processorRegistry: string;
        datastreamRegistry: string;
        conditionVerifierRegistry: string;
    }
}
export const registryContracts: RegistryContracts = {
    // Sepolia (see deployments-11155111.json).
    11155111: {
        processorRegistry: "0xB854C5F10fc3a2D706CC108F9818Be9a977dFb52",
        datastreamRegistry: "0x682604a1122d27A088b1c1E8812AB77bD73f6f9E",
        conditionVerifierRegistry: "0xf9481Ea865977c3de8107dAA448Db80C9E5dBc45",
    },
    13113: {
        processorRegistry: "0x0000000000000000000000000000000000000000",
        datastreamRegistry: "0x0000000000000000000000000000000000000000",
        conditionVerifierRegistry: "0x0000000000000000000000000000000000000000",
    },
}