import { HexString, RevealConditions } from "./types/protocol/common";
// import { WrappedCircuit, createCircuit } from "nihilium-circuits";
// import { WrappedCircuit, createCircuit } from "./circuit-wrapper_remove";
import dotenv from "dotenv";

dotenv.config();





export type EnvSettings = {
    sc_addresses: Map<RevealConditions, HexString>,   
    sc_circuits: Map<RevealConditions, HexString>    

}

const dev_settings: EnvSettings = {
    sc_addresses: new Map([
        [RevealConditions.TOP_LEVEL, "0000000000000000000000000000000000000000"],
        [RevealConditions.TIMELOCK, "0000000000000000000000000000000000000000"],
        [RevealConditions.IDENTITY_PROOF, "0000000000000000000000000000000000000000"],
        [RevealConditions.NON_INTERVENTION_PROOF, "0000000000000000000000000000000000000000"]
    ]),
    sc_circuits: new Map([  
        [RevealConditions.TOP_LEVEL, "0000000000000000000000000000000000000000"],
        [RevealConditions.TIMELOCK, "0000000000000000000000000000000000000000"],
        [RevealConditions.IDENTITY_PROOF, "0000000000000000000000000000000000000000"],
        [RevealConditions.NON_INTERVENTION_PROOF, "0000000000000000000000000000000000000000"]
    ])
}

const stage_settings: EnvSettings = {
    sc_addresses: new Map([
        [RevealConditions.TOP_LEVEL, "0000000000000000000000000000000000000000"],
        [RevealConditions.TIMELOCK, "0000000000000000000000000000000000000000"],
        [RevealConditions.IDENTITY_PROOF, "0000000000000000000000000000000000000000"],
        [RevealConditions.NON_INTERVENTION_PROOF, "0000000000000000000000000000000000000000"]
    ]),
    sc_circuits: new Map([  
        [RevealConditions.TOP_LEVEL, "0000000000000000000000000000000000000000"],
        [RevealConditions.TIMELOCK, "0000000000000000000000000000000000000000"],
        [RevealConditions.IDENTITY_PROOF, "0000000000000000000000000000000000000000"],
        [RevealConditions.NON_INTERVENTION_PROOF, "0000000000000000000000000000000000000000"]
    ])
}

async function get_prod_settings(): Promise<EnvSettings> {
    throw new Error("Not implemented");
}




export async function get_env_settings(env:string = ""): Promise<EnvSettings> {
    const env_settings = process.env.ENV;
    if (env === "" && env_settings) {
        env = env_settings;
    }
    if (env === "dev") {
        return dev_settings;
    } else if (env === "stage") {
        return stage_settings;
    } else if (env === "prod") {
        return await get_prod_settings();
    } else {
        throw new Error("Invalid environment, set ENV=dev, stage, or prod");
    }
}
