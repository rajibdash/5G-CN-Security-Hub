// SPDX-License-Identifier: GPL-2.0-only
//
// Author: Rajib Dash
// Description: How much transmit power a ground attacker needs to jam a satellite cell,
// compared with a ground cell, using the 3GPP propagation models of ns-3.
//
// This program links against ns-3, which is licensed under GPL-2.0-only, so this file
// carries the same license. See external-models/README.md for how to build and run it.
//
// Satellite parameters: TR 38.821 v16.2.0 table 6.1.1.1-1 (S band, 2 GHz).
// Propagation: TR 38.811 (satellite) and TR 38.901 (ground), as implemented in ns-3.49.

#include "ns3/channel-condition-model.h"
#include "ns3/constant-position-mobility-model.h"
#include "ns3/core-module.h"
#include "ns3/geocentric-constant-position-mobility-model.h"
#include "ns3/node.h"
#include "ns3/three-gpp-propagation-loss-model.h"

#include <cmath>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

using namespace ns3;

namespace
{

const double FREQUENCY_HZ = 2e9;
const double EARTH_RADIUS_M = 6371e3;
const double NOISE_FIGURE_DB = 7.0;     // Handheld device; TR 38.821 leaves it open
const double SINR_LIMIT_DB = -6.0;      // Below this, the device loses the cell
const double CAPTURE_MARGIN_DB = 3.0;   // A false signal must be this much stronger
const double NOISE_DBM_PER_MHZ = -174.0 + 60.0 + NOISE_FIGURE_DB;
const double LATITUDE = 45.0;
const double LONGITUDE = 10.0;

/// One serving cell: where its signal comes from and how strong it is.
struct Cell
{
    std::string label;
    double eirpDbmPerMhz; //!< Transmitted power density, antenna gain included
    double lossDb;        //!< Path loss to the device
};

/// Return a propagation model with fixed conditions and without random shadowing.
Ptr<ThreeGppPropagationLossModel>
Model(Ptr<ThreeGppPropagationLossModel> model, bool lineOfSight)
{
    Ptr<ChannelConditionModel> condition;
    if (lineOfSight)
    {
        condition = CreateObject<AlwaysLosChannelConditionModel>();
    }
    else
    {
        condition = CreateObject<NeverLosChannelConditionModel>();
    }
    model->SetAttribute("Frequency", DoubleValue(FREQUENCY_HZ));
    model->SetAttribute("ShadowingEnabled", BooleanValue(false));
    model->SetAttribute("ChannelConditionModel", PointerValue(condition));
    model->SetAttribute("EnforceParameterRanges", BooleanValue(false));
    return model;
}

/// Return the path loss in dB between two places. The models need a node for each.
double
Loss(Ptr<ThreeGppPropagationLossModel> model, Ptr<MobilityModel> a, Ptr<MobilityModel> b)
{
    for (auto mobility : {a, b})
    {
        CreateObject<Node>()->AggregateObject(mobility);
    }
    return -model->CalcRxPower(0.0, a, b);
}

/// Return the path loss from a satellite at a given height and elevation to the device.
double
SatelliteLoss(double heightM, double elevationDeg, bool lineOfSight)
{
    double elevation = elevationDeg * M_PI / 180.0;
    // Angle at the Earth's centre between the device and the point below the satellite
    double central = std::acos(EARTH_RADIUS_M * std::cos(elevation) / (EARTH_RADIUS_M + heightM)) -
                     elevation;
    auto satellite = CreateObject<GeocentricConstantPositionMobilityModel>();
    auto device = CreateObject<GeocentricConstantPositionMobilityModel>();
    satellite->SetGeographicPosition(
        Vector(LATITUDE + central * 180.0 / M_PI, LONGITUDE, heightM));
    device->SetGeographicPosition(Vector(LATITUDE, LONGITUDE, 1.5));
    for (auto mobility : {satellite, device})
    {
        mobility->SetCoordinateTranslationReferencePoint(Vector(LATITUDE, LONGITUDE, 0.0));
    }
    return Loss(Model(CreateObject<ThreeGppNTNSuburbanPropagationLossModel>(), lineOfSight),
                satellite,
                device);
}

/// Return the path loss between two places on the ground, a given distance apart.
double
GroundLoss(Ptr<ThreeGppPropagationLossModel> model, double distanceM, double heightM)
{
    auto transmitter = CreateObject<ConstantPositionMobilityModel>();
    auto device = CreateObject<ConstantPositionMobilityModel>();
    transmitter->SetPosition(Vector(0.0, 0.0, heightM));
    device->SetPosition(Vector(distanceM, 0.0, 1.5));
    return Loss(model, transmitter, device);
}

/// Return the attacker's EIRP density that pushes the device below the SINR limit.
double
JammingEirp(const Cell& cell, double attackerLossDb)
{
    double signal = cell.eirpDbmPerMhz - cell.lossDb;
    double noise = std::pow(10.0, NOISE_DBM_PER_MHZ / 10.0);
    double allowed = std::pow(10.0, (signal - SINR_LIMIT_DB) / 10.0) - noise;
    if (allowed <= 0)
    {
        return -INFINITY; // Already below the limit without any attacker
    }
    return 10.0 * std::log10(allowed) + attackerLossDb;
}

/// Print a power density over 20 MHz in a readable unit.
std::string
Power(double dbmPerMhz)
{
    double milliwatts = std::pow(10.0, (dbmPerMhz + 10.0 * std::log10(20.0)) / 10.0);
    std::ostringstream text;
    text << std::fixed;
    if (std::isinf(milliwatts) || milliwatts <= 0)
    {
        text << "none";
    }
    else if (milliwatts < 1.0)
    {
        text << std::setprecision(0) << milliwatts * 1000 << " µW";
    }
    else if (milliwatts < 1000.0)
    {
        text << std::setprecision(1) << milliwatts << " mW";
    }
    else if (milliwatts < 1e6)
    {
        text << std::setprecision(1) << milliwatts / 1e3 << " W";
    }
    else if (milliwatts < 1e9)
    {
        text << std::setprecision(1) << milliwatts / 1e6 << " kW";
    }
    else
    {
        text << std::setprecision(0) << milliwatts / 1e9 << " MW";
    }
    return text.str();
}

} // namespace

int
main(int argc, char* argv[])
{
    CommandLine cmd(__FILE__);
    cmd.Parse(argc, argv);

    std::vector<Cell> cells;
    for (bool lineOfSight : {true, false})
    {
        std::string view = lineOfSight ? "open sky" : "behind buildings";
        // Set 1: 34 dBW/MHz for LEO-600 and 59 dBW/MHz for GEO; Set 2: 28 dBW/MHz
        cells.push_back({"LEO 600 km, set 1, 90°, " + view, 64.0,
                         SatelliteLoss(600e3, 90.0, lineOfSight)});
        cells.push_back({"LEO 600 km, set 1, 30°, " + view, 64.0,
                         SatelliteLoss(600e3, 30.0, lineOfSight)});
        cells.push_back({"LEO 600 km, set 2, 30°, " + view, 58.0,
                         SatelliteLoss(600e3, 30.0, lineOfSight)});
        cells.push_back({"GEO, set 1, 30°, " + view, 89.0,
                         SatelliteLoss(35786e3, 30.0, lineOfSight)});
        // A macro cell: 46 dBm over 20 MHz and 8 dBi, 25 m high, 500 m away (TR 38.901 UMa)
        cells.push_back({"Ground cell 500 m away, " + view, 46.0 - 13.0 + 8.0,
                         GroundLoss(Model(CreateObject<ThreeGppUmaPropagationLossModel>(),
                                          lineOfSight),
                                    500.0,
                                    25.0)});
    }

    // The attacker stands on a roof or a mast 10 m high, in the street of the device
    std::vector<double> distances = {100.0, 1000.0, 5000.0};
    std::vector<double> attackerLoss;
    auto street = Model(CreateObject<ThreeGppUmiStreetCanyonPropagationLossModel>(), true);
    for (double distance : distances)
    {
        attackerLoss.push_back(GroundLoss(street, distance, 10.0));
    }

    std::cout << "| Serving cell | Signal at the device | SNR | Jammer needed at 100 m "
                 "| at 1 km | at 5 km | False cell needed at 1 km |\n";
    std::cout << "| --- | --- | --- | --- | --- | --- | --- |\n";
    std::cout << std::fixed;
    for (const auto& cell : cells)
    {
        double signal = cell.eirpDbmPerMhz - cell.lossDb;
        std::cout << "| " << cell.label << " | " << std::setprecision(1) << signal
                  << " dBm/MHz | " << signal - NOISE_DBM_PER_MHZ << " dB";
        for (double loss : attackerLoss)
        {
            std::cout << " | " << Power(JammingEirp(cell, loss));
        }
        std::cout << " | " << Power(signal + CAPTURE_MARGIN_DB + attackerLoss[1]) << " |\n";
    }
    std::cout << "\nPowers are the attacker's EIRP over 20 MHz. The device loses the cell below "
              << SINR_LIMIT_DB << " dB SINR. Path loss from the attacker: ";
    for (size_t i = 0; i < distances.size(); ++i)
    {
        std::cout << std::setprecision(1) << attackerLoss[i] << " dB at " << distances[i] / 1000
                  << " km" << (i + 1 < distances.size() ? ", " : ".\n");
    }
    return 0;
}
