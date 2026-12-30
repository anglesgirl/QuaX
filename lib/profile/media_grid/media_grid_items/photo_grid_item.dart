part of 'media_grid_item.dart';
import 'package:quax/network/ech_image.dart';

class PhotoGridItem extends MediaGridItem {
  const PhotoGridItem({
    required super.tweetId,
    required super.username,
    required super.thumbnailUrl,
    required super.aspectRatio,
    required super.mediaIndex,
    required super.media,
  });

  @override
  Widget toWidget(BuildContext context) {
    return ExtendedImage(
      image: EchNetworkImageProvider('$thumbnailUrl:medium'),
      fit: BoxFit.cover,
    );
  }
}