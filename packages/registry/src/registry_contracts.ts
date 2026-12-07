export type RegistryContracts = {

    [chainId: number]: {
        processorRegistry: string;
        datastreamRegistry: string;
        conditionVerifierRegistry: string;
    }
}
export const registryContracts: RegistryContracts = {
    // Sepolia (see deployments-11155111.json). Datastream and condition-verifier registries are not deployed yet.
    11155111: {
        processorRegistry: "0xB854C5F10fc3a2D706CC108F9818Be9a977dFb52",
        datastreamRegistry: "0x0000000000000000000000000000000000000000",
        conditionVerifierRegistry: "0x0000000000000000000000000000000000000000",
    },
    13113: {
        processorRegistry: "0x0000000000000000000000000000000000000000",
        datastreamRegistry: "0x0000000000000000000000000000000000000000",
        conditionVerifierRegistry: "0x0000000000000000000000000000000000000000",
    },
}