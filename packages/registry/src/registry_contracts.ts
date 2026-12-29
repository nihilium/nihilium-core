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
        processorRegistry: "0x766C98e6134fdF99113a108594D7a5C2aba53718",
        datastreamRegistry: "0xD609037d972551292dE88C3F7FE9c615C35a268e",
        conditionVerifierRegistry: "0xf9481Ea865977c3de8107dAA448Db80C9E5dBc45",
        slashingAuthority: "0xA0456eAcCB5F835cF6C7dbEb7D6d5E642ea9bc3A",
    },
    13113: {
        processorRegistry: "0x0000000000000000000000000000000000000000",
        datastreamRegistry: "0x0000000000000000000000000000000000000000",
        conditionVerifierRegistry: "0x0000000000000000000000000000000000000000",
        slashingAuthority: "0x0000000000000000000000000000000000000000",
    },
}