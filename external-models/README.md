<h1 align="center">Simulations of TN-NTN security</h1>

These programs check the satellite rules of the Security Hub with independent tools. None of them is needed to install or use the package. The [TN-NTN design](../docs/design/ntn-security.md#11-simulation-results) explains what the results mean.

| File | Tool | What it checks | Run time |
| --- | --- | --- | --- |
| [compare_orbit_sgp4.py](compare_orbit_sgp4.py) | [SGP4](https://pypi.org/project/sgp4/) 2.27 | The Hub's orbit calculation against the standard model for published orbits | under 1 s |
| [handover_keys.pv](handover_keys.pv) | [ProVerif](https://proverif.inria.fr/) 2.05 | Which radio keys an attacker learns after a satellite base station is taken over | under 1 s |
| [ntn_jamming.cc](ntn_jamming.cc) | [ns-3](https://www.nsnam.org/) 3.49 | How much power a ground attacker needs to jam a satellite cell | under 1 s, after the build |

## How to run them

**SGP4** needs Python 3.10 or later:

```sh
pip install sgp4==2.27
python external-models/compare_orbit_sgp4.py
```

**ProVerif** is built from source with OCaml. Then:

```sh
proverif external-models/handover_keys.pv
```

**ns-3** needs a C++ compiler, CMake, and Ninja. Only five modules and the modules they need are built:

```sh
git clone --branch ns-3.49 --depth 1 https://gitlab.com/nsnam/ns-3-dev.git ns-3
cp external-models/ntn_jamming.cc ns-3/scratch/
cd ns-3
cmake -S . -B out -G Ninja -DCMAKE_BUILD_TYPE=Release -DNS3_EXAMPLES=OFF -DNS3_TESTS=OFF \
  -DNS3_ENABLED_MODULES="propagation;spectrum;antenna;mobility;buildings"
cmake --build out --target scratch_ntn_jamming
./build/scratch/ns3.49-ntn_jamming
```

On macOS, set `DYLD_LIBRARY_PATH=build/lib` before the last command.

## Licenses

ns-3 is licensed under GPL-2.0-only, so `ntn_jamming.cc`, which is built with it, carries the same license. The rest of this repository is GPL-3.0-only. SGP4 is licensed under MIT, and ProVerif under the GNU GPL version 2. ProVerif only reads `handover_keys.pv`, so the model keeps this repository's license. No code of these tools is copied here.

## Tools that were not run

| Tool | Why it matters | Why it was not run |
| --- | --- | --- |
| [OpenAirInterface](https://gitlab.eurecom.fr/oai/openairinterface5g), [OCUDU](https://gitlab.com/ocudu/ocudu), [UERANSIM](https://github.com/aligungr/UERANSIM), [Open5GS](https://github.com/open5gs/open5gs) | A real 5G stack with satellite support, for tasks V1 to V9 | They need a Linux test host |
| [Tamarin](https://tamarin-prover.com/) | Detailed models of 5G handovers already exist for it | ProVerif answered the question here; Tamarin would confirm it with the published models |
| [5G-LENA](https://5g-lena.cttc.es/) on ns-3 | Complete 5G radio, also over satellites | The jamming question needs only the propagation models |
| [OMNeT++](https://omnetpp.org/) with [Simu5G](https://simu5g.org/) | System-level 5G simulation | Same as 5G-LENA |
