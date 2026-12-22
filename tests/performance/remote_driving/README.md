# Scenario: Remote Driving Centre

**All figures here are assumptions.** No real system gave them. Change them when we know better.

People at a centre drive vehicles remotely. The traffic of four vehicles arrives on one gigabit interface. MCR copies it to three places: the driver, a safety observer and a recorder.

| Stream, for each vehicle | Marking | Traffic |
| --- | --- | --- |
| Front camera | AF41 | 8 Mbit/s, 30 frames/s, a key frame of 150 KB every 2 s |
| Two side cameras | AF41 | 3 Mbit/s each, 30 frames/s, a key frame of 56 KB every 2 s |
| Voice | EF | 50 packets/s of 172 bytes |
| Vehicle status | EF | 50 packets/s of 100 bytes |

A log upload of 100 Mbit/s without a marking goes to the recorder only.

| Step, 8 s each | What happens | What people need |
| --- | --- | --- |
| 1 normal | The key frames of the cameras are spread over time | Each frame is complete and on time. Voice has no gap. |
| 2 key frames | All cameras send their key frames at the same moment | The same |
| 3 upload | The log upload starts, and continues to the end | The same |
| 4 observer | A second observer of vehicle 1 joins, and leaves after 4 s | The same, and the other vehicles notice nothing |
| 5 crash | The MCR worker is killed after 2 s | Picture and voice return quickly. How quickly is not decided. |

Not in the scenario: the commands to the vehicle, the radio link, and whether remote driving is safe.

## Measurement

`measure.py` plays the scenario and reports for each step. It has no pass mark.

- **Added delay of a frame:** from the last packet of the frame at the input of MCR to the last copy at the output.
- **Incomplete frame:** one or more packets of the frame did not arrive.
- **Longest gap:** the longest time without a packet of a stream. Without a fault, it is about 20 ms for voice and 33 ms for a camera.

The times are kernel timestamps on both sides of MCR. The interfaces are virtual, on one machine, so the delay of a real network card is not included.

```bash
cargo build --release --bins
sudo python3 tests/performance/remote_driving/measure.py target/release
```
