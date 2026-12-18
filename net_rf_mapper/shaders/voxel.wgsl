struct Camera {
    view_proj: mat4x4<f32>,
};


@group(0)
@binding(0)
var<uniform> camera: Camera;



struct VertexInput {

    // Per-vertex: one of the 8 corners of the unit cube, in
    // model-local space (see CUBE_VERTICES in
    // src/renderer/geometry.rs). Constant across every instance of a
    // given draw call.
    @location(0)
    position: vec3<f32>,

    // Per-instance: the voxel's world-space grid coordinate (see
    // Instance::position / Instance::layout in
    // src/renderer/geometry.rs). Added to `position` below to place
    // this cube at its measured location instead of stacking every
    // voxel at the origin.
    @location(1)
    instance_position: vec3<f32>,

    // Per-instance: normalized signal strength in [0, 1] (see
    // Instance::strength).
    @location(2)
    strength: f32,
};



struct VertexOutput {

    @builtin(position)
    position: vec4<f32>,

    @location(0)
    strength: f32,
};



@vertex
fn vs_main(
    input: VertexInput
)
-> VertexOutput {

    var out: VertexOutput;

    let world_position = input.position + input.instance_position;

    out.position =
        camera.view_proj *
        vec4<f32>(
            world_position,
            1.0
        );


    out.strength =
        input.strength;


    return out;
}



@fragment
fn fs_main(
    input: VertexOutput
)
-> @location(0) vec4<f32> {

    // NOTE: `input.strength` already arrives normalized to [0, 1] from
    // `Instance::strength` (see src/renderer/geometry.rs and
    // src/voxel/map.rs), so no clamping is needed here. If the source
    // dBm range (MIN_DBM/MAX_DBM in src/voxel/map.rs) ever changes,
    // nothing in this shader needs to — normalization happens entirely
    // on the Rust side.
    let s = input.strength;
    let srgb = vec3<f32>(s, s * 0.25, 1.0 - s);
    let linear = pow(srgb, vec3<f32>(2.2));

    return vec4<f32>(linear, 1.0);
}
